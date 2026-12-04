package core

import (
	"errors"
	"net/netip"
	"strings"
)

// Runtime-only editor for the public build (which has blank site credentials).
// This deliberately supports only the existing SGFG deployment transport profiles.
func TUNSelection(host, auth, transportPassword, mode string, ep netip.AddrPort, floor OMHYSecurityPolicy) (Selection, error) {
	if len(host) == 0 || len(host) > 253 || host != strings.ToLower(host) || len(auth) == 0 || len(auth) > 512 || len(transportPassword) == 0 || len(transportPassword) > 512 {
		return Selection{}, errors.New("需有效的 TLS 主机名和两个节点凭据（均仅在内存中使用）")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		for _, s := range strings.Split(host, ".") {
			if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
				return Selection{}, errors.New("无效的证书主机名")
			}
			for _, r := range s {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return Selection{}, errors.New("请输入证书的 ASCII/IDNA 主机名")
				}
			}
		}
	}
	t := Transport(mode)
	min, max := t.portRange()
	if !t.Valid() || int(ep.Port()) < min || int(ep.Port()) > max {
		return Selection{}, errors.New("固定上游端口不在已部署的 SGFG 模式范围内")
	}
	n := Node{Name: "session", Host: host, Password: auth, DirectBlink: nodeBlink(transportPassword), TurtleorBlink: nodeBlink(transportPassword)}
	s, e := BuildSelection(t, n)
	if e != nil {
		return Selection{}, e
	}
	s.Port = int(ep.Port())
	s.SecurityFloor = floor
	return s, nil
}
