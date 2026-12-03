//go:build windows

package core

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func tunPrivateListener(ctx context.Context) (net.Listener, error) {
	// SO_EXCLUSIVEADDRUSE must be set before bind. Do not let another local
	// process claim our live port with SO_REUSEADDR and capture the credential.
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var opt error
		if err := raw.Control(func(fd uintptr) {
			opt = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, ^windows.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return opt
	}}
	return lc.Listen(ctx, "tcp4", "127.0.0.1:0")
}

func captureTUNUplink(ctx context.Context, ep netip.AddrPort) (*tunUplink, error) {
	var addr windows.Sockaddr
	network, local := "udp4", "0.0.0.0:0"
	if ep.Addr().Is4() {
		addr = &windows.SockaddrInet4{Port: int(ep.Port()), Addr: ep.Addr().As4()}
	} else {
		addr = &windows.SockaddrInet6{Port: int(ep.Port()), Addr: ep.Addr().As16()}
		network, local = "udp6", "[::]:0"
	}
	var idx uint32
	// GetBestInterfaceEx consults the local route table; it sends no packet.
	if err := windows.GetBestInterfaceEx(addr, &idx); err != nil {
		return nil, fmt.Errorf("读取 TUN 启动前的上行接口: %w", err)
	}
	if idx == 0 || (ep.Addr().Is4() && idx >= 1<<24) {
		return nil, errors.New("不能安全绑定上行接口索引")
	}
	row := func() (windows.MibIfRow2, error) {
		r := windows.MibIfRow2{InterfaceIndex: idx}
		err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &r)
		if err != nil {
			return r, err
		}
		// MIB_IF_ROW2 flag bit 0 is HardwareInterface (MS SDK netioapi.h).
		if r.InterfaceIndex != idx || r.InterfaceLuid == 0 || r.InterfaceGuid == (windows.GUID{}) ||
			r.InterfaceAndOperStatusFlags&1 == 0 || r.OperStatus != windows.IfOperStatusUp || r.Type == windows.IF_TYPE_SOFTWARE_LOOPBACK || r.Type == windows.IF_TYPE_TUNNEL || r.TunnelType != 0 || strings.EqualFold(windows.UTF16ToString(r.Alias[:]), "SGFG-TUN") {
			return r, errors.New("需要一个已启用的物理上行接口（不接受虚拟网卡或 SGFG-TUN）")
		}
		return r, nil
	}
	initial, err := row()
	if err != nil {
		return nil, err
	}
	healthy := stickyTUNCheck(func() error {
		current, err := row()
		if err != nil {
			return err
		}
		if current.InterfaceLuid != initial.InterfaceLuid || current.InterfaceGuid != initial.InterfaceGuid || current.NetworkGuid != initial.NetworkGuid {
			return errors.New("原物理上行接口已变更，请重新连接")
		}
		return nil
	})
	lc := net.ListenConfig{Control: func(family, _ string, raw syscall.RawConn) error {
		if family != network {
			return errors.New("TUN 上行地址族不匹配")
		}
		if err := healthy(); err != nil {
			return err
		}
		var opErr error
		controlErr := raw.Control(func(fd uintptr) {
			const unicastIF = 31 // IP_UNICAST_IF / IPV6_UNICAST_IF, ws2ipdef.h
			s := windows.Handle(fd)
			level, index := windows.IPPROTO_IPV6, idx
			if family == "udp4" {
				// Winsock IPv4 sets the 24-bit interface index in network byte
				// order. IPv6 uses host byte order; Windows targets are LE.
				level, index = windows.IPPROTO_IP, bits.ReverseBytes32(idx)
			} else if opErr = windows.SetsockoptInt(s, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 1); opErr != nil {
				return
			}
			opErr = windows.SetsockoptInt(s, level, unicastIF, int(index))
			if opErr != nil {
				return
			}
			// Both getters return the index in host byte order.
			var actual int
			actual, opErr = windows.GetsockoptInt(s, level, unicastIF)
			if opErr == nil && uint32(actual) != idx {
				opErr = errors.New("操作系统未确认指定的上行接口")
			}
		})
		if controlErr != nil {
			return controlErr
		}
		return opErr
	}}
	open := func(peer net.Addr) (*net.UDPConn, error) {
		if !sameTUNPeer(peer, ep) {
			return nil, errors.New("TUN 上游地址与已固定的节点不一致")
		}
		conn, err := lc.ListenPacket(ctx, network, local)
		if err != nil {
			return nil, err
		}
		if err = healthy(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		udp, ok := conn.(*net.UDPConn)
		if !ok {
			_ = conn.Close()
			return nil, errors.New("TUN 上行不是 UDP 套接字")
		}
		return udp, nil
	}
	return &tunUplink{peer: ep, open: open, healthy: healthy}, nil
}
