package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sgfg-ng/internal/core"
)

func (m *Manager) floorLocked() (core.OMHYSecurityPolicy, error) {
	if m.policyPath() == "" {
		return m.memFloor, nil
	}
	var f core.OMHYSecurityPolicy
	b, e := os.ReadFile(m.policyPath() + ".security")
	if errors.Is(e, os.ErrNotExist) {
		return f, nil
	}
	if e != nil {
		return f, e
	}
	if len(b) > 1024 {
		return f, errors.New("本地安全锁文件异常，不会放宽要求")
	}
	return decodeFloor(b)
}

type floorDisk struct {
	Version int    `json:"version"`
	PQC     bool   `json:"requirePQC"`
	Group   string `json:"pqcGroup"`
	MLDSA   bool   `json:"requireMLDSA"`
}

func encodeFloor(f core.OMHYSecurityPolicy) ([]byte, error) {
	return json.Marshal(floorDisk{1, f.RequirePQC, f.PQCGroup, f.RequireMLDSA})
}
func decodeFloor(b []byte) (core.OMHYSecurityPolicy, error) {
	bad := func() (core.OMHYSecurityPolicy, error) {
		return core.OMHYSecurityPolicy{}, errors.New("本地安全锁文件无效；连接已拒绝，不使用较弱的默认配置")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return bad()
	}
	seen := map[string]bool{}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return bad()
		}
		s, ok := key.(string)
		if !ok || seen[s] || s != "version" && s != "requirePQC" && s != "pqcGroup" && s != "requireMLDSA" {
			return bad()
		}
		seen[s] = true
		var v any
		if e = d.Decode(&v); e != nil || v == nil {
			return bad()
		}
	}
	if len(seen) != 4 {
		return bad()
	}
	if _, e = d.Token(); e != nil {
		return bad()
	}
	if _, e = d.Token(); e != io.EOF {
		return bad()
	}
	var v floorDisk
	if e := json.Unmarshal(b, &v); e != nil || v.Version != 1 {
		return bad()
	}
	f := core.OMHYSecurityPolicy{RequirePQC: v.PQC, PQCGroup: v.Group, RequireMLDSA: v.MLDSA}
	return f.Merge(core.OMHYSecurityPolicy{})
}
func (m *Manager) TUNFloor() (core.OMHYSecurityPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.floorLocked()
}
func (m *Manager) SetTUNFloor(next core.OMHYSecurityPolicy, confirm bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tun != nil {
		return errors.New("请先断开 TUN")
	}
	if _, e := next.Merge(core.OMHYSecurityPolicy{}); e != nil {
		return e
	}
	prev, e := m.floorLocked()
	if e != nil {
		return e
	}
	if prev != next && !confirm && (prev.RequirePQC || prev.RequireMLDSA || prev.PQCGroup != "") {
		return errors.New("变更现有传输安全锁需要明确确认")
	}
	if path := m.policyPath(); path != "" {
		b, e := encodeFloor(next)
		if e != nil {
			return e
		}
		return writeSettings(path+".security", b)
	}
	m.memFloor = next
	return nil
}
