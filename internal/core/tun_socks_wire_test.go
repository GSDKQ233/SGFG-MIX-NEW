package core

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const tunTestSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type tunTestPkt struct {
	addr string
	data string
}
type tunTestDgram struct {
	to, from chan tunTestPkt
	closed   chan struct{}
	once     sync.Once
}

func mockDgram() *tunTestDgram {
	return &tunTestDgram{to: make(chan tunTestPkt, 64), from: make(chan tunTestPkt, 64), closed: make(chan struct{})}
}
func (d *tunTestDgram) Send(p []byte, a string) error {
	select {
	case <-d.closed:
		return io.ErrClosedPipe
	case d.to <- tunTestPkt{a, string(p)}:
		return nil
	}
}
func (d *tunTestDgram) Receive() ([]byte, string, error) {
	select {
	case <-d.closed:
		return nil, "", io.EOF
	case p := <-d.from:
		return []byte(p.data), p.addr, nil
	}
}
func (d *tunTestDgram) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

type tunPipeFixture struct {
	c        net.Conn
	stopped  chan struct{}
	udp      *tunTestDgram
	udpCalls atomic.Int32
	tcpCalls chan string
}

func tunPipe(t *testing.T) *tunPipeFixture { t.Helper(); return tunPipeWithResolver(t, nil) }
func tunPipeWithResolver(t *testing.T, resolve func(string) (netip.Addr, error)) *tunPipeFixture {
	t.Helper()
	c, s := net.Pipe()
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	f := &tunPipeFixture{c: c, stopped: make(chan struct{}), udp: mockDgram(), tcpCalls: make(chan string, 8)}
	up := tunUpstream{resolve: resolve, tcp: func(dest string) (net.Conn, error) {
		f.tcpCalls <- dest
		x, y := net.Pipe()
		go func() { defer y.Close(); _, _ = io.Copy(y, y) }()
		return x, nil
	}, udp: func() (tunDatagrams, error) { f.udpCalls.Add(1); return f.udp, nil }}
	go func() { defer close(f.stopped); runTUNSOCKS(s, up, tunTestSecret) }()
	t.Cleanup(func() {
		_ = c.Close()
		select {
		case <-f.stopped:
		case <-time.After(2 * time.Second):
			t.Error("private connection failed to stop")
		}
	})
	return f
}
func tsWrite(t *testing.T, w io.Writer, b []byte) {
	t.Helper()
	if err := tunWrite(w, b); err != nil {
		t.Fatal(err)
	}
}
func tsWant(t *testing.T, r io.Reader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("wire: got %x want %x (%v)", got, want, err)
	}
}
func tsAuth(t *testing.T, c net.Conn, username, secret string, ok bool) {
	t.Helper()
	tsWrite(t, c, []byte{5, 2, 0, 2})
	tsWant(t, c, []byte{5, 2})
	frame := append([]byte{1, byte(len(username))}, username...)
	frame = append(frame, byte(len(secret)))
	frame = append(frame, secret...)
	tsWrite(t, c, frame)
	if ok {
		tsWant(t, c, []byte{1, 0})
	} else {
		tsWant(t, c, []byte{1, 1})
	}
}
func tunReplyBytes(rep byte) []byte { return []byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0} }
func tunMagicRequest() []byte {
	domain := "sp.v2.udp-over-tcp.arpa"
	b := append([]byte{5, 1, 0, 3, byte(len(domain))}, domain...)
	return append(b, 0, 0) // regular SOCKS address, reserved magic port zero
}
func (f *tunPipeFixture) startUoT(t *testing.T) {
	t.Helper()
	tsAuth(t, f.c, "sgfg", tunTestSecret, true)
	tsWrite(t, f.c, tunMagicRequest())
	tsWant(t, f.c, tunReplyBytes(0))
}
func tsNoUp(t *testing.T, f *tunPipeFixture) {
	t.Helper()
	if f.udpCalls.Load() != 0 || len(f.tcpCalls) != 0 {
		t.Fatal("unexpected upstream activity")
	}
}
func tsStopped(t *testing.T, f *tunPipeFixture) {
	t.Helper()
	select {
	case <-f.stopped:
	case <-time.After(time.Second):
		t.Fatal("did not close")
	}
}
func tsPacket(t *testing.T, d *tunTestDgram, addr, data string) {
	t.Helper()
	select {
	case p := <-d.to:
		if p.addr != addr || p.data != data {
			t.Fatalf("got %+v; wanted %s / %q", p, addr, data)
		}
	case <-time.After(time.Second):
		t.Fatal("no upstream packet")
	}
}

func TestTUNSOCKSAuthenticationPrecedesAnyUpstream(t *testing.T) {
	for _, tc := range []struct{ name, user, pw string }{{"bad-user", "sgfx", tunTestSecret}, {"truncated", "sgfg", tunTestSecret[:63]}, {"bad-password", "sgfg", strings.Repeat("f", 64)}} {
		t.Run(tc.name, func(t *testing.T) {
			f := tunPipe(t)
			tsAuth(t, f.c, tc.user, tc.pw, false)
			tsStopped(t, f)
			tsNoUp(t, f)
		})
	}
	t.Run("no downgrade", func(t *testing.T) {
		f := tunPipe(t)
		tsWrite(t, f.c, []byte{5, 2, 0, 1})
		tsWant(t, f.c, []byte{5, 255})
		tsStopped(t, f)
		tsNoUp(t, f)
	})
	t.Run("bare stream", func(t *testing.T) {
		f := tunPipe(t)
		tsWrite(t, f.c, []byte{0, 4, 1, 2, 3})
		tsStopped(t, f)
		tsNoUp(t, f)
	})
	for _, secret := range []string{"", "1234", strings.Repeat("z", 64), strings.Repeat("f", 66)} {
		if validTUNSecret(secret) {
			t.Fatal("invalid secret configuration accepted")
		}
	}
}

func TestTUNSOCKSStrictRequests(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request []byte
		reply   byte
	}{
		{"no-bind", []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}, 7},
		{"no-udp-associate", []byte{5, 3, 0, 1, 127, 0, 0, 1, 46, 20}, 7},
		{"bad-address-family", []byte{5, 1, 0, 90}, 8},
		{"empty-dns", []byte{5, 1, 0, 3, 0, 0, 53}, 8},
		{"dns-host-port-injection", []byte{5, 1, 0, 3, 3, 'a', ':', '2', 0, 53}, 8},
		{"unspecified-connect", []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 80}, 8},
		{"zero-port", []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tunPipe(t)
			tsAuth(t, f.c, "sgfg", tunTestSecret, true)
			tsWrite(t, f.c, tc.request)
			tsWant(t, f.c, tunReplyBytes(tc.reply))
			tsStopped(t, f)
			tsNoUp(t, f)
		})
	}
	t.Run("reserved-not-zero", func(t *testing.T) {
		f := tunPipe(t)
		tsAuth(t, f.c, "sgfg", tunTestSecret, true)
		tsWrite(t, f.c, []byte{5, 1, 1})
		tsStopped(t, f)
		tsNoUp(t, f)
	})
}

func TestTUNSOCKSTCPPipelined(t *testing.T) {
	f := tunPipe(t)
	tsAuth(t, f.c, "sgfg", tunTestSecret, true)
	host := "echo.invalid"
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, 1, 187)
	req = append(req, []byte("payload at CONNECT")...)
	tsWrite(t, f.c, req)
	tsWant(t, f.c, tunReplyBytes(0))
	tsWant(t, f.c, []byte("payload at CONNECT"))
	if dest := <-f.tcpCalls; dest != "echo.invalid:443" || f.udpCalls.Load() != 0 {
		t.Fatal(dest)
	}
}

func TestTUNUoTConnectedGoldenAndPeerPin(t *testing.T) {
	f := tunPipe(t)
	f.startUoT(t)
	tsNoUp(t, f)
	// UoT v2 request uses regular RFC1928 IPv4=1; no address in packets.
	tsWrite(t, f.c, []byte{1, 1, 192, 0, 2, 7, 0, 53, 0, 3, 'd', 'n', 's'})
	tsPacket(t, f.udp, "192.0.2.7:53", "dns")
	f.udp.from <- tunTestPkt{"192.0.2.9:53", "wrong ip"}
	f.udp.from <- tunTestPkt{"192.0.2.7:54", "wrong port"}
	f.udp.from <- tunTestPkt{"[::ffff:192.0.2.7]:53", "yes"}
	tsWant(t, f.c, []byte{0, 3, 'y', 'e', 's'})
	if f.udpCalls.Load() != 1 || len(f.tcpCalls) != 0 {
		t.Fatal("unexpected association dials")
	}
	_ = f.udp.Close()
	tsStopped(t, f)
}

func TestTUNUoTNonconnectGolden(t *testing.T) {
	f := tunPipe(t)
	f.startUoT(t)
	tsWrite(t, f.c, []byte{0, 1, 0, 0, 0, 0, 0, 0}) // request hint, no connection to 0.0.0.0
	tsNoUp(t, f)
	// Non-connect packets use 0=v4,1=v6,2=domain, unlike request header.
	tsWrite(t, f.c, []byte{0, 192, 0, 2, 3, 1, 187, 0, 3, 'o', 'n', 'e'})
	tsPacket(t, f.udp, "192.0.2.3:443", "one")
	tsWrite(t, f.c, []byte{2, 6, 'a', '.', 't', 'e', 's', 't', 0, 80, 0, 3, 't', 'w', 'o'})
	tsPacket(t, f.udp, "a.test:80", "two")
	ip6 := netip.MustParseAddr("2001:db8::fe").As16()
	fr := append([]byte{1}, ip6[:]...)
	fr = append(fr, 0x13, 0x88, 0, 1, 'z')
	tsWrite(t, f.c, fr)
	tsPacket(t, f.udp, "[2001:db8::fe]:5000", "z")
	f.udp.from <- tunTestPkt{"bad:99999", "never"}
	f.udp.from <- tunTestPkt{"[2001:db8::fe]:5000", "z"}
	tsWant(t, f.c, fr)
	f.udp.from <- tunTestPkt{"a.test:80", "two"}
	tsWant(t, f.c, []byte{2, 6, 'a', '.', 't', 'e', 's', 't', 0, 80, 0, 3, 't', 'w', 'o'})
	if f.udpCalls.Load() != 1 || len(f.tcpCalls) != 0 {
		t.Fatal("shared/extra upstream")
	}
}

func TestTUNUoTRejectsMalformedOrUnpinnable(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  []byte
	}{
		{"bad-mode", []byte{2}},
		{"bad-request-type", []byte{1, 0}},
		{"connected-empty", []byte{1, 1, 0, 0, 0, 0, 0, 0}},
		{"connected-domain-no-dns-fallback", []byte{1, 3, 1, 'a', 0, 53}},
		{"bad-frame-type", []byte{0, 1, 0, 0, 0, 0, 0, 0, 3}},
		{"empty-frame-domain", []byte{0, 1, 0, 0, 0, 0, 0, 0, 2, 0}},
		{"zero-frame-port", []byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tunPipe(t)
			f.startUoT(t)
			tsWrite(t, f.c, tc.req)
			tsStopped(t, f)
			tsNoUp(t, f)
		})
	}
	f := tunPipe(t)
	f.startUoT(t)
	tsWrite(t, f.c, []byte{1, 1, 192, 0, 2, 7, 0, 53, 0, 8, 1})
	_ = f.c.Close()
	tsStopped(t, f)
	tsNoUp(t, f)
}

func TestTUNUoTBoundedDropPreservesFraming(t *testing.T) {
	f := tunPipe(t)
	f.startUoT(t)
	req := []byte{1, 1, 192, 0, 2, 7, 0, 53}
	req = append(req, 0, 0) // empty OMHY payload invalid; do not open upstream
	req = binary.BigEndian.AppendUint16(req, tunMaxDatagram+1)
	req = append(req, bytes.Repeat([]byte{3}, tunMaxDatagram+1)...)
	req = append(req, 0, 2, 'o', 'k')
	tsWrite(t, f.c, req)
	tsPacket(t, f.udp, "192.0.2.7:53", "ok")
	f.udp.from <- tunTestPkt{"192.0.2.7:53", strings.Repeat("x", tunMaxDatagram+1)}
	f.udp.from <- tunTestPkt{"192.0.2.7:53", "ok"}
	tsWant(t, f.c, []byte{0, 2, 'o', 'k'})
}

func TestTUNUoTConnectedNamePinsBeforeRemoteDatagrams(t *testing.T) {
	for _, allow := range []bool{true, false} {
		var n atomic.Int32
		f := tunPipeWithResolver(t, func(host string) (netip.Addr, error) {
			n.Add(1)
			if host != "game.invalid" || !allow {
				return netip.Addr{}, io.ErrClosedPipe
			}
			return netip.MustParseAddr("192.0.2.7"), nil
		})
		f.startUoT(t)
		host := "game.invalid"
		hdr := append([]byte{1, 3, byte(len(host))}, host...)
		hdr = append(hdr, 0, 53)
		tsWrite(t, f.c, hdr)
		if n.Load() != 0 {
			t.Fatal("mere preface triggered a DNS request")
		}
		tsNoUp(t, f)
		tsWrite(t, f.c, []byte{0, 3, 'd', 'n', 's'})
		if !allow {
			tsStopped(t, f)
			tsNoUp(t, f)
			if n.Load() != 1 {
				t.Fatal("missing resolution")
			}
			continue
		}
		tsPacket(t, f.udp, "192.0.2.7:53", "dns")
		tsWrite(t, f.c, []byte{0, 1, 'b'})
		tsPacket(t, f.udp, "192.0.2.7:53", "b")
		f.udp.from <- tunTestPkt{"game.invalid:53", "no"}
		f.udp.from <- tunTestPkt{"192.0.2.9:53", "no"}
		f.udp.from <- tunTestPkt{"192.0.2.7:54", "no"}
		f.udp.from <- tunTestPkt{"192.0.2.7:53", "ok"}
		tsWant(t, f.c, []byte{0, 2, 'o', 'k'})
		if n.Load() != 1 {
			t.Fatal("domain re-resolved mid-session")
		}
		_ = f.c.Close()
		tsStopped(t, f)
	}
}
