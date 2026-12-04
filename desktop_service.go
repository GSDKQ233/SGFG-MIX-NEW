package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// DesktopService connects the embedded Vue pages to the same installed desktop as the tray.
type DesktopService struct {
	mu      sync.Mutex
	app     *application.App
	window  *application.WebviewWindow
	pending bool
}

func (s *DesktopService) attach(app *application.App, w *application.WebviewWindow) {
	s.mu.Lock()
	s.app, s.window = app, w
	pending := s.pending
	s.pending = false
	s.mu.Unlock()
	if pending {
		s.OpenManagement()
	}
}

func (s *DesktopService) focus(manage bool) {
	s.mu.Lock()
	w, app := s.window, s.app
	if w == nil {
		s.pending = s.pending || manage
	}
	s.mu.Unlock()
	if w == nil {
		return
	}
	w.UnMinimise()
	w.Show()
	w.Focus()
	if manage {
		app.Event.Emit("sgfg:open-management")
	}
}

func (s *DesktopService) OpenManagement() { s.focus(true) }

var allowedManagement = map[string]bool{
	"summary": true, "nodes": true, "rules-save": true, "rules-undo": true,
	"node-save": true, "node-delete": true, "node-test": true, "select-node": true,
	"diagnose": true, "test-route": true, "flows": true, "prefs-save": true,
	"geo-settings": true, "geo-now": true, "geo-undo": true,
}
var desktopNodeID = regexp.MustCompile("^[A-Z0-9][A-Z0-9_-]{0,23}$")

func (s *DesktopService) Dispatch(action string, payload string) (string, error) {
	home, err := desktopHome()
	if err != nil {
		return "", err
	}
	if len(payload) > 1000000 || !json.Valid([]byte(payload)) {
		return "", errors.New("请求格式不对，请重试。")
	}
	var node struct {
		ID string `json:"id"`
	}
	switch action {
	case "start", "start-tun":
		if json.Unmarshal([]byte(payload), &node) != nil || !desktopNodeID.MatchString(node.ID) {
			return "", errors.New("请选择有效节点。")
		}
	}
	exe := filepath.Join(home, "python", "python.exe")
	args := []string{"-I", "-B", "-S", filepath.Join(home, "sgfg.py")}
	api := allowedManagement[action]
	switch {
	case api:
		args = append(args, "manage", action)
	case action == "status" || action == "stop":
		args = append(args, action)
	case action == "start":
		args = append(args, "start", "--node", node.ID)
	case action == "start-tun" || action == "recover" || action == "sync-protected":
		exe = filepath.Join(home, "SGFG-Desktop.exe")
		args = []string{action}
		if action == "start-tun" {
			args = append(args, node.ID)
		}
	default:
		return "", errors.New("不支持这个操作。")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = home
	hideDesktopChild(cmd)
	if api {
		cmd.Stdin = strings.NewReader(payload)
	}
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	if err = cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", errors.New("服务没有及时响应，请稍后查看状态。")
		}
		message := strings.TrimSpace(diag.String())
		if len(message) > 1100 {
			message = message[:1100]
		}
		if message == "" {
			message = fmt.Sprintf("操作没有完成：%v", err)
		}
		return "", errors.New(message)
	}
	if api || action == "status" {
		if out.Len() > 2000000 || !json.Valid(out.Bytes()) {
			return "", errors.New("桌面服务返回的数据无法读取。")
		}
		return strings.TrimSpace(out.String()), nil
	}
	return "{}", nil
}

func wantsManagement(args []string) bool {
	for _, v := range args {
		if v == "--manage" {
			return true
		}
	}
	return false
}
func ensureDesktopTray() {
	home, err := desktopHome()
	if err != nil {
		return
	}
	exe := filepath.Join(home, "SGFG-Desktop.exe")
	if _, err = os.Stat(exe); err != nil {
		return
	}
	cmd := exec.Command(exe, "tray")
	cmd.Dir = home
	hideDesktopChild(cmd)
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}
