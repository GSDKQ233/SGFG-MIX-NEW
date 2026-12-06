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
	"unicode/utf8"

	"github.com/wailsapp/wails/v3/pkg/application"
)

const (
	desktopHomePage       = "/"
	desktopManagementPage = "/manage"
)

// DesktopService connects the embedded Vue pages to the same installed desktop as the tray.
type DesktopService struct {
	mu          sync.Mutex
	window      *application.WebviewWindow
	pendingPage string
}

func (s *DesktopService) attach(w *application.WebviewWindow) {
	s.mu.Lock()
	s.window = w
	hasPending := s.pendingPage != ""
	s.mu.Unlock()
	if hasPending {
		s.focus("")
	}
}

func (s *DesktopService) focus(page string) {
	s.mu.Lock()
	if page != "" {
		s.pendingPage = page
	}
	w := s.window
	s.mu.Unlock()
	if w == nil {
		return
	}

	application.InvokeAsync(func() {
		s.mu.Lock()
		page := s.pendingPage
		s.pendingPage = ""
		s.mu.Unlock()
		if page != "" {
			// Same-document navigation keeps the mounted Vue views and their drafts.
			w.ExecJS(fmt.Sprintf("window.location.hash = %q", page))
		}
		w.UnMinimise()
		w.Show()
		w.Focus()
	})
}

func (s *DesktopService) OpenManagement() { s.focus(desktopManagementPage) }

var allowedManagement = map[string]bool{
	"summary": true, "nodes": true, "rules-save": true, "rules-undo": true,
	"node-save": true, "node-delete": true, "node-test": true, "select-node": true,
	"diagnose": true, "test-route": true, "flows": true, "prefs-save": true,
	"geo-settings": true, "geo-now": true, "geo-undo": true,
}
var desktopNodeID = regexp.MustCompile("^[A-Z0-9][A-Z0-9_-]{0,23}$")
var desktopSessionID = regexp.MustCompile("^[a-f0-9]{32}$")

func desktopMayElevate(action string) bool {
	return action == "start-tun" || action == "stop-tun" || action == "recover" || action == "sync-protected"
}

// IDs select a target only; the installed controller checks authority and the live object again.
func desktopStopArgs(action, payload string) ([]string, error) {
	var target struct {
		Session    string `json:"session"`
		Generation string `json:"generation"`
	}
	if json.Unmarshal([]byte(payload), &target) != nil || !desktopSessionID.MatchString(target.Session) {
		return nil, errors.New("连接会话不明确，未发送断开请求。")
	}
	if action == "stop-tun" && desktopSessionID.MatchString(target.Generation) {
		return []string{"stop-tun", target.Session, target.Generation}, nil
	}
	if action == "stop" && target.Generation == "" {
		return []string{"stop", "--local-session", target.Session}, nil
	}
	return nil, errors.New("连接代次或断开模式不明确，未发送断开请求。")
}

func desktopCommandFailure(action string, code int, stderr []byte, err error) (string, error) {
	if desktopMayElevate(action) && code == 1223 { // Win32 ERROR_CANCELLED
		return `{"outcome":"elevation-cancelled"}`, nil
	}
	raw := bytes.TrimSpace(stderr)
	if !utf8.Valid(raw) {
		return "", fmt.Errorf("桌面服务返回了无法读取的错误信息（退出码 %d）。请查看当前连接和守护状态。", code)
	}
	if len(raw) > 1100 {
		n := 1100
		for !utf8.RuneStart(raw[n]) {
			n--
		}
		return "", errors.New(string(raw[:n]) + "…")
	}
	if len(raw) > 0 {
		return "", errors.New(string(raw))
	}
	if desktopMayElevate(action) && code >= 0 {
		return "", fmt.Errorf("操作没有完成（退出码 %d）。请查看当前连接和守护状态。", code)
	}
	return "", fmt.Errorf("操作没有完成：%w", err)
}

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
	case action == "status":
		args = append(args, action)
	case action == "stop" || action == "stop-tun":
		stopArgs, err := desktopStopArgs(action, payload)
		if err != nil {
			return "", err
		}
		if action == "stop-tun" {
			exe = filepath.Join(home, "SGFG-Desktop.exe")
			args = stopArgs
		} else {
			args = append(args, stopArgs...)
		}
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
	if desktopMayElevate(action) {
		// Presentation only: the native helper still uses runas and all normal
		// Guard checks. The foreground application owns all error notifications.
		cmd.Env = append(cmd.Environ(), "SGFG_DESKTOP_CALLER_UI=1")
	}
	if api {
		cmd.Stdin = strings.NewReader(payload)
	}
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	if err = cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", errors.New("服务没有及时响应，请稍后查看状态。")
		}
		code := -1
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			code = exited.ExitCode()
		}
		return desktopCommandFailure(action, code, diag.Bytes(), err)
	}
	if api || action == "status" {
		if out.Len() > 2000000 || !json.Valid(out.Bytes()) {
			return "", errors.New("桌面服务返回的数据无法读取。")
		}
		return strings.TrimSpace(out.String()), nil
	}
	return "{}", nil
}

// Only the managed desktop build uses the local Desktop node store as its home.
func desktopStartupURL(args []string, managed bool) string {
	if managed {
		return "/?edition=desktop#/manage"
	}
	if page := requestedDesktopPage(args); page != "" {
		return "/#" + page
	}
	return "/"
}

func requestedDesktopPage(args []string) string {
	for _, v := range args {
		switch v {
		case "--home":
			return desktopHomePage
		case "--manage":
			return desktopManagementPage
		}
	}
	return ""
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
