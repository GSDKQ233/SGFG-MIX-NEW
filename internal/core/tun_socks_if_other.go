//go:build !windows

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

func captureTUNUplink(context.Context, netip.AddrPort) (*tunUplink, error) {
	return nil, errors.New("SGFG 的物理接口绑定仅支持 Windows")
}
func tunPrivateListener(context.Context) (net.Listener, error) {
	return nil, errors.New("SGFG TUN 仅支持 Windows")
}
