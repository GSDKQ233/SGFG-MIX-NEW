package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	omclient "github.com/zjl88858/oh-my-hysteria/core/v2/client"
)

type tunUplink struct {
	peer    netip.AddrPort
	open    func(net.Addr) (*net.UDPConn, error)
	healthy func() error
}

// StartTUNOMHY creates only an authenticated TCP listener on an exclusively
// owned, ephemeral IPv4 loopback port. Capture the Windows uplink BEFORE the
// sidecar installs any routes. No DNS lookup or upstream dial occurs here.
func StartTUNOMHY(sel Selection, endpoint netip.AddrPort, secret string, traffic *Traffic, log func(string, string)) (*OMHYInstance, error) {
	if !validTUNSecret(secret) {
		return nil, errors.New("TUN 回环密钥必须是 32 字节的十六进制编码")
	}
	// Fail missing/invalid configuration (including TLS security floor)
	// before starting the capture or telling the caller a listener is ready.
	factory := &blinkConnFactory{options: sel.BlinkConfig().options()}
	if err := sel.BlinkConfig().validate(); err != nil {
		return nil, fmt.Errorf("Blink 参数无效: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	source := tunPinnedConfigSource(ctx, sel, endpoint, factory)
	if _, err := source(); err != nil {
		cancel()
		return nil, err
	}
	pin, err := captureTUNUplink(ctx, endpoint)
	if err != nil {
		cancel()
		return nil, err
	}
	factory.pin = pin
	dnsSlots := make(chan struct{}, 8) // bounded per session, only for connected UDP names
	serve := func(c net.Conn, hy omclient.Client) {
		runTUNSOCKS(c, tunUpstream{tcp: hy.TCP, resolve: func(name string) (netip.Addr, error) { return resolveTUNName(ctx, hy.TCP, name, dnsSlots, nil) }, udp: func() (tunDatagrams, error) { return hy.UDP() }}, secret)
	}
	inst, err := startOMHYListener(cancel, factory, source, func() (net.Listener, error) { return tunPrivateListener(ctx) }, serve, traffic, log)
	if err != nil {
		return nil, err
	}
	inst.wg.Add(1)
	go func() {
		defer inst.wg.Done()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if ctx.Err() != nil {
					return
				}
				if err := pin.healthy(); err != nil {
					// The route guard remains owned by the parent. Disable
					// all uplinks (including open streams) until manual restart.
					factory.Close()
					inst.client.Close()
					if log != nil && ctx.Err() == nil {
						log("error", "原物理上行接口已失效；TUN 不会回退到其他接口，请断开后重新连接")
					}
					return
				}
			}
		}
	}()
	return inst, nil
}

func tunPinnedConfigSource(ctx context.Context, sel Selection, ep netip.AddrPort, f *blinkConnFactory) func() (*omclient.Config, error) {
	return func() (*omclient.Config, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		minPort, maxPort := sel.Transport.portRange()
		if !sel.Transport.Valid() || !ep.IsValid() || !ep.Addr().IsGlobalUnicast() || ep.Addr().Zone() != "" || ep.Addr().Is4In6() || int(ep.Port()) != sel.Port || sel.Port < minPort || sel.Port > maxPort {
			return nil, errors.New("TUN 需要所选节点模式的固定单播 IP 和端口")
		}
		if _, err := tunHost(sel.Node.Host); err != nil {
			return nil, errors.New("TUN 需要原 OMHY 节点的 TLS 服务器名")
		}
		// New independent upstream config on every attempt (OMHY mutates
		// its config). Only the UDP address is pinned; TLS identity is not.
		return makeOMHYConfig(sel, net.UDPAddrFromAddrPort(ep), f)
	}
}

func sameTUNPeer(a net.Addr, want netip.AddrPort) bool {
	u, ok := a.(*net.UDPAddr)
	if !ok || u == nil {
		return false
	}
	ap := u.AddrPort()
	return ap.IsValid() && ap.Port() == want.Port() && ap.Addr().Unmap() == want.Addr()
}

// This deliberately exposes only the PacketConn contract. Batch/OOB sends
// cannot bypass the exact peer restriction below. The regular non-TUN
// transport retains its existing UDP socket capabilities unchanged.
type tunPeerPacketConn struct {
	net.PacketConn
	peer netip.AddrPort
}

func (c *tunPeerPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if !sameTUNPeer(a, c.peer) {
		return 0, errors.New("TUN 拒绝变更上游地址或端口")
	}
	return c.PacketConn.WriteTo(b, a)
}
func (c *tunPeerPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(b)
		if err != nil || sameTUNPeer(a, c.peer) {
			return n, a, err
		}
	}
}

// A detected identity/link failure is sticky for this TUN session even if the
// numeric interface index is reused or the adapter comes back a moment later.
func stickyTUNCheck(check func() error) func() error {
	var mu sync.Mutex
	var failure error
	return func() error {
		mu.Lock()
		defer mu.Unlock()
		if failure == nil {
			failure = check()
		}
		return failure
	}
}
