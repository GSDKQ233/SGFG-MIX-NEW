package proxy

import "errors"

func (m *Manager) StopTUN() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tun == nil {
		return errors.New("没有活动的 TUN 会话")
	}
	return m.stopTUNLocked()
}
