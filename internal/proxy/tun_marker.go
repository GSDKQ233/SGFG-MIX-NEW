package proxy

import (
	"errors"
	"os"
)

// A stale marker is a conservative UI/legacy-probe interlock, never proof of an
// OS filter. An elevated, ownership-checked recovery is authoritative.
func (m *Manager) setTUNMarker(on bool) error {
	if m.settingsPath == "" {
		return nil
	}
	path := m.settingsPath + ".tun-hold"
	if on {
		return writeSettings(path, []byte("explicit recovery may be required\n"))
	}
	e := os.Remove(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	return e
}
