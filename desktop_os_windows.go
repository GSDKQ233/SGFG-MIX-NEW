//go:build windows

package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"os/exec"
	"path/filepath"
	"syscall"
)

func desktopHome() (string, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return "", errors.New("请以普通用户身份打开 SGFG 管理。")
	}
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "SGFG", "Desktop"), nil
}
func hideDesktopChild(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} }
