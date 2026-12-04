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
		return Selection{}, errors.New("请填写证书域名、认证密码和 Mariner 密码")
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
		return Selection{}, errors.New("这个端口不属于所选传输方式")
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
