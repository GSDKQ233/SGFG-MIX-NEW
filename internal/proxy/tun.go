package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sgfg-ng/internal/core"
	"sgfg-ng/internal/filterhelper"
	"sgfg-ng/internal/sysproxy"
	"sgfg-ng/internal/tunpolicy"
	"strings"
	"sync/atomic"
)

type TUNRequest struct {
	Transport         string `json:"transport"`
	TLSHost           string `json:"tlsHost"`
	Endpoint          string `json:"endpoint"`
	Auth              string `json:"auth"`
	TransportPassword string `json:"transportPassword"`
	RequirePQC        bool   `json:"requirePQC"`
	PQCGroup          string `json:"pqcGroup"`
	RequireMLDSA      bool   `json:"requireMLDSA"`
	Consent           bool   `json:"consent"`
}
type TUNStatus struct {
	Lab               bool   `json:"lab"`
	Active            bool   `json:"active"`
	RecoverySuggested bool   `json:"recoverySuggested"`
	Upstream          string `json:"upstream"`
	TCP               string `json:"tcp"`
	UDP               string `json:"udp"`
}

func (m *Manager) TUNStatus() TUNStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := TUNStatus{Lab: tunpolicy.LabEnabled, Active: m.tun != nil, RecoverySuggested: m.tunQuarantine, Upstream: "未核验", TCP: "未实测", UDP: "未实测"}
	if m.tun != nil && m.tunHealth != nil {
		s.Upstream = m.tunHealth.current()
	}
	return s
}
func (m *Manager) policyPath() string {
	if m.settingsPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.settingsPath), "tun-policy-v1.json")
}
func readPolicyPath(path string) (tunpolicy.Profile, error) {
	s, e := os.Stat(path)
	if e != nil {
		return tunpolicy.Profile{}, e
	}
	if !s.Mode().IsRegular() || s.Size() > tunpolicy.MaxPolicyBytes {
		return tunpolicy.Profile{}, errors.New("本地策略文件无效")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return tunpolicy.Profile{}, e
	}
	return tunpolicy.Parse(string(b))
}
func (m *Manager) SavedPolicy() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.savedPolicyLocked()
}
func (m *Manager) savedPolicyLocked() (string, error) {
	path := m.policyPath()
	if path == "" {
		if m.memPolicy != "" {
			return m.memPolicy, nil
		}
		return tunpolicy.Initial().JSON(), nil
	}
	p, e := readPolicyPath(path)
	if errors.Is(e, os.ErrNotExist) {
		return tunpolicy.Initial().JSON(), nil
	}
	if e != nil {
		return "", e
	}
	return p.JSON(), nil
}
func (m *Manager) SaveTUNPolicy(raw string) (string, error) {
	p, e := tunpolicy.Parse(raw)
	if e != nil {
		return "", e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tun != nil {
		return "", errors.New("请先断开 TUN 再应用新规则")
	}
	old, e := m.savedPolicyLocked()
	if e != nil {
		return "", e
	}
	next := p.JSON()
	if path := m.policyPath(); path != "" {
		if old != next {
			if e = writeSettings(path+".previous", []byte(old)); e != nil {
				return "", e
			}
			if e = writeSettings(path, []byte(next)); e != nil {
				return "", e
			}
		}
	} else if old != next {
		m.previousPolicy = old
		m.memPolicy = next
	}
	return next, nil
}
func (m *Manager) RestoreTUNPolicy() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tun != nil {
		return "", errors.New("请先断开 TUN")
	}
	path := m.policyPath()
	if path == "" {
		if m.previousPolicy == "" {
			return "", errors.New("没有上一份有效规则")
		}
		m.memPolicy, m.previousPolicy = m.previousPolicy, ""
		return m.memPolicy, nil
	}
	p, e := readPolicyPath(path + ".previous")
	if e != nil {
		return "", e
	}
	v := p.JSON()
	return v, writeSettings(path, []byte(v))
}
func (m *Manager) StartTUN(cfg TUNRequest) error {
	if !tunpolicy.LabEnabled {
		return errors.New("此构建只提供规则编辑/预演；未开启 Windows 隔离验收运行开关")
	}
	if !cfg.Consent {
		return errors.New("请先确认测试期间会限制整机联网")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != StateIdle || m.tunQuarantine || m.probes != 0 {
		return errors.New("请先结束旧连接、节点探测或处理上次残留的隔离")
	}
	ptxt, e := m.savedPolicyLocked()
	if e != nil {
		return e
	}
	p, e := tunpolicy.Parse(ptxt)
	if e != nil {
		return e
	}
	if p.HasProcess() {
		return errors.New("进程路径规则可预演，暂不开放实际接管")
	}
	on, e := sysproxy.IsOn()
	if e != nil {
		return e
	}
	if on {
		return errors.New("已有启用的系统代理；不会覆盖它，请先在其所有者处停用")
	}
	ep, e := netip.ParseAddrPort(cfg.Endpoint)
	if e != nil {
		return errors.New("请提供明确的 IP:端口（IPv6 请用方括号）")
	}
	secret := make([]byte, 32)
	if _, e := rand.Read(secret); e != nil {
		return e
	}
	key := hex.EncodeToString(secret)
	if e := tunpolicy.ValidateBridge(1, key, ep.String()); e != nil {
		return e
	}
	floor := core.OMHYSecurityPolicy{RequirePQC: cfg.RequirePQC, PQCGroup: cfg.PQCGroup, RequireMLDSA: cfg.RequireMLDSA}
	saved, e := m.floorLocked()
	if e != nil {
		return e
	}
	floor, e = saved.Merge(floor)
	if e != nil {
		return e
	}
	sel, e := core.TUNSelection(cfg.TLSHost, cfg.Auth, cfg.TransportPassword, cfg.Transport, ep, floor)
	if e != nil {
		return e
	}
	traffic := &core.Traffic{}
	health := &tunHealth{}
	// Authentication/flows are lazy. The verified helper arms the guard before the engine can request transport.
	inst, e := core.StartTUNOMHY(sel, ep, key, traffic, health.log)
	if e != nil {
		return fmt.Errorf("专用本机通道初始化失败：%w", e)
	}
	a, e := netip.ParseAddrPort(inst.Addr())
	if e != nil || !a.Addr().IsLoopback() {
		inst.Close()
		return errors.New("本机专用通道未绑定回环")
	}
	if e := m.setTUNMarker(true); e != nil {
		inst.Close()
		return e
	}
	f, e := filterhelper.StartTUN(p, int(a.Port()), key, ep.String())
	if e != nil {
		inst.Close()
		m.tunQuarantine = true
		return fmt.Errorf("TUN 未启动；不要切换旧模式，如有残留请显式恢复：%w", e)
	}
	m.tun = f
	m.tunHealth = health
	m.proxy = inst
	m.traffic = traffic
	m.state = StateConnected
	m.tunQuarantine = false
	m.emitState()
	go m.watchTUN(f)
	return nil
}
func (m *Manager) watchTUN(f *filterhelper.Client) {
	<-f.Done()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tun != f {
		return
	}
	m.tun = nil
	m.tunHealth = nil
	m.tunQuarantine = true
	m.closeProxyLocked()
	m.state = StateIdle
	m.traffic.Freeze()
	m.log("error", "TUN 控制中断；未切回直连。请检查后显式执行恢复。")
	m.emitState()
}
func (m *Manager) stopTUNLocked() error {
	f := m.tun
	m.closeProxyLocked()
	e := f.Close()
	m.tun = nil
	m.tunHealth = nil
	if e == nil {
		e = m.setTUNMarker(false)
	}
	m.tunQuarantine = e != nil
	m.state = StateIdle
	m.traffic.Freeze()
	m.emitState()
	return e
}
func (m *Manager) RecoverTUN(consent bool) error {
	if !consent {
		return errors.New("显式恢复会解除 SGFG 自己的隔离")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != StateIdle || m.probes != 0 {
		return errors.New("当前存在连接或探测，不能解除隔离")
	}
	if e := filterhelper.RecoverTUN(); e != nil {
		return e
	}
	if e := m.setTUNMarker(false); e != nil {
		return e
	}
	m.tunQuarantine = false
	m.emitState()
	return nil
}

// Parse only SGFG's own handshake callback; no hostname, token, or exception payload is saved in status.
type tunHealth struct{ authenticated atomic.Bool }

func (h *tunHealth) log(level, msg string) {
	if level == "info" && strings.HasPrefix(msg, "OMHY 已连接 #") {
		h.authenticated.Store(true)
	}
}
func (h *tunHealth) current() string {
	if h.authenticated.Load() {
		return "本次会话曾完成上游认证（不代表当前可达）"
	}
	return "等待首个实际代理流量；尚无握手凭证"
}
