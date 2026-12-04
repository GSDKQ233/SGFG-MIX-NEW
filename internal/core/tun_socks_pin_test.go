package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
)

func TestTUNPinnedConfigNoLookupOrPortRotation(t *testing.T) {
	// .invalid never resolves: these calls must not require DNS, even when
	// the TLS identity is a host rather than the literal bootstrap endpoint.
	s := Selection{Transport: TransportOMHYDirect, Node: Node{Host: "sni.not-a-real-node.invalid", Password: "test"}, Port: DirectPortMin}
	s.SecurityFloor.RequirePQC = true
	ep := netip.AddrPortFrom(netip.MustParseAddr("2001:db8::7"), uint16(s.Port))
	ctx, cancel := context.WithCancel(context.Background())
	source := tunPinnedConfigSource(ctx, s, ep, &blinkConnFactory{})
	for i := 0; i < 12; i++ {
		cfg, e := source()
		if e != nil {
			t.Fatal(e)
		}
		if cfg.ServerAddr.String() != ep.String() || cfg.TLSConfig.ServerName != s.Node.Host || cfg.TLSConfig.InsecureSkipVerify || !cfg.QUICConfig.RequirePQC {
			t.Fatal("pin/identity/security floor diverged")
		}
		cfg.ServerAddr.(*net.UDPAddr).Port++ // mutable upstream config must not alter next attempt
	}
	cancel()
	if _, e := source(); !errors.Is(e, context.Canceled) {
		t.Fatal("canceled pin reopened")
	}
	for _, bad := range []string{"127.0.0.1:10520", "0.0.0.0:10520", "198.51.100.2:10521", "[::ffff:198.51.100.2]:10520", "[fe80::1%12]:10520", "224.0.0.1:10520"} {
		ep := netip.MustParseAddrPort(bad)
		if _, e := tunPinnedConfigSource(context.Background(), s, ep, &blinkConnFactory{})(); e == nil {
			t.Fatal("bad pin accepted:", bad)
		}
	}
}
func TestTUNStickyPhysicalFailure(t *testing.T) {
	calls := 0
	check := stickyTUNCheck(func() error {
		calls++
		if calls == 2 {
			return errors.New("interface replaced")
		}
		return nil
	})
	if check() != nil || check() == nil || check() == nil || calls != 2 {
		t.Fatal("transient failure silently became a new route")
	}
}

type tunMockPacketConn struct {
	net.PacketConn
	next   []net.Addr
	writes int
}

func (m *tunMockPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(m.next) == 0 {
		return 0, nil, io.EOF
	}
	a := m.next[0]
	m.next = m.next[1:]
	p[0] = byte(len(m.next))
	return 1, a, nil
}
func (m *tunMockPacketConn) WriteTo(p []byte, a net.Addr) (int, error) {
	m.writes++
	return len(p), nil
}
func TestTUNOuterPacketConnAcceptsOnlyExactEndpoint(t *testing.T) {
	ep := netip.MustParseAddrPort("198.51.100.18:10520")
	peer := net.UDPAddrFromAddrPort(ep)
	other := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.18:10521"))
	mock := &tunMockPacketConn{next: []net.Addr{other, peer}}
	c := tunPeerPacketConn{PacketConn: mock, peer: ep}
	var b [32]byte
	if n, e := c.WriteTo(b[:], other); e == nil || n != 0 || mock.writes != 0 {
		t.Fatal("foreign datagram left socket")
	}
	if n, e := c.WriteTo(b[:], peer); e != nil || n != len(b) || mock.writes != 1 {
		t.Fatal("pinned datagram rejected", e)
	}
	if n, a, e := c.ReadFrom(b[:]); e != nil || n != 1 || a != peer || len(mock.next) != 0 {
		t.Fatal("foreign datagram accepted")
	}
}
