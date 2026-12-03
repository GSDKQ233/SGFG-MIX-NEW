//go:build !windows

package sysproxy

import "errors"

var errUnsupported = errors.New("Windows system proxy settings are unavailable on this platform")

func On(string) error         { return errUnsupported }
func Off() error              { return errUnsupported }
func IsOn() (bool, error)     { return false, errUnsupported }
func Server() (string, error) { return "", errUnsupported }
