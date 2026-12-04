//go:build !windows

package main

import (
	"errors"
	"os/exec"
)

func desktopHome() (string, error)   { return "", errors.New("桌面管理需要 Windows。") }
func hideDesktopChild(cmd *exec.Cmd) {}
