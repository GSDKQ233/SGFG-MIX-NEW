package core

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Private SOCKS hop, not a public SOCKS service. Implemented against RFC 1928,
// RFC 1929, and https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/.
// There is deliberately no UDP listener and no SOCKS no-auth negotiation.
const (
	tunSocksUser        = "sgfg"
	tunMagicV2          = "sp.v2.udp-over-tcp.arpa"
	tunHandshakeTimeout = 15 * time.Second
	tunUDPIdle          = 5 * time.Minute
	// OMHY v1.4.0 uses a 4096-byte message serialization buffer including
	// destination and header. A 3800-byte payload still fits its longest
	// supported address here. Do not send it an oversize packet to silently lose.
	tunMaxDatagram = 3800
)

var errTUNWire = errors.New("invalid private TUN proxy request")

type tunDatagrams interface {
	Send([]byte, string) error
	Receive() ([]byte, string, error)
	Close() error
}

type tunUpstream struct {
	resolve func(string) (netip.Addr, error) // optional for the standalone protocol tests; no direct/local DNS fallback
	tcp     func(string) (net.Conn, error)
	udp     func() (tunDatagrams, error)
}

func validTUNSecret(secret string) bool {
	if len(secret) != 64 {
		return false
	}
	var b [32]byte
	_, err := hex.Decode(b[:], []byte(secret))
	return err == nil
}

// No package state or peer address inference: only the authenticated TCP stream
// owns its association. An unavailable upstream has no alternate/direct path.
func runTUNSOCKS(c net.Conn, up tunUpstream, secret string) {
	defer c.Close()
	if !validTUNSecret(secret) || c.SetDeadline(time.Now().Add(tunHandshakeTimeout)) != nil {
		return
	}
	r := bufio.NewReader(c)
	if !tunAuth(r, c, secret) {
		return
	}
	var cmd [3]byte
	if _, err := io.ReadFull(r, cmd[:]); err != nil || cmd[0] != 5 || cmd[2] != 0 {
		return
	}
	if cmd[1] != 1 {
		tunReply(c, 7)
		return
	} // BIND, UDP ASSOCIATE etc. unsupported
	a, err := readTunAddr(r, false)
	if err != nil {
		tunReply(c, 8)
		return
	}
	switch a.host {
	case tunMagicV2:
		// sing-box sends its UoT v2 header only after CONNECT succeeds. This
		// response means the local framing endpoint exists, not an OMHY dial.
		if tunReply(c, 0) == nil {
			runTUNUoT(r, c, up)
		}
		return
	case "sp.udp-over-tcp.arpa": // never forward an unsupported reserved v1 name
		tunReply(c, 7)
		return
	}
	if !a.usable() {
		tunReply(c, 8)
		return
	}
	remote, err := up.tcp(a.String())
	if err != nil {
		tunReply(c, 5)
		return
	}
	defer remote.Close()
	if tunReply(c, 0) != nil || c.SetDeadline(time.Time{}) != nil {
		return
	}
	tunDuplex(func() { _, _ = io.Copy(remote, r) }, func() { _, _ = io.Copy(c, remote) }, func() { _ = c.Close(); _ = remote.Close() })
}

func tunAuth(r *bufio.Reader, w io.Writer, secret string) bool {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil || head[0] != 5 {
		return false
	}
	var field [255]byte
	n := int(head[1])
	if _, err := io.ReadFull(r, field[:n]); err != nil {
		return false
	}
	if bytes.IndexByte(field[:n], 2) < 0 {
		_ = tunWrite(w, []byte{5, 255})
		return false
	}
	if tunWrite(w, []byte{5, 2}) != nil {
		return false
	}
	if _, err := io.ReadFull(r, head[:]); err != nil || head[0] != 1 || head[1] == 0 {
		_ = tunWrite(w, []byte{1, 1})
		return false
	}
	n = int(head[1])
	if _, err := io.ReadFull(r, field[:n]); err != nil {
		return false
	}
	userOK := subtle.ConstantTimeCompare(field[:n], []byte(tunSocksUser))
	pl, err := r.ReadByte()
	if err != nil || pl == 0 {
		_ = tunWrite(w, []byte{1, 1})
		return false
	}
	if _, err = io.ReadFull(r, field[:pl]); err != nil {
		return false
	}
	ok := userOK & subtle.ConstantTimeCompare(field[:pl], []byte(secret))
	clear(field[:])
	return tunWrite(w, []byte{1, byte(1 - ok)}) == nil && ok == 1
}

func tunReply(w io.Writer, rep byte) error {
	return tunWrite(w, []byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
}

func tunWrite(w io.Writer, p []byte) error {
	if n, err := w.Write(p); err != nil {
		return err
	} else if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

type tunAddr struct {
	host string
	port uint16
}

func (a tunAddr) String() string { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }
func (a tunAddr) usable() bool {
	if a.port == 0 || a.host == "" {
		return false
	}
	ip, err := netip.ParseAddr(a.host)
	return err != nil || (!ip.IsUnspecified() && !ip.IsMulticast() && ip.Zone() == "")
}

func tunHost(s string) (string, error) {
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" {
			return "", errTUNWire
		}
		return ip.Unmap().String(), nil
	}
	// Only unambiguous ASCII DNS hostnames; no empty/overlong labels, control
	// characters, zones, brackets or colons that could change host:port syntax.
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return "", errTUNWire
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errTUNWire
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", errTUNWire
			}
		}
	}
	return strings.ToLower(s), nil
}

// Regular SOCKS types (1,4,3) are used in *both* request headers. Only the
// variable-destination per-datagram headers use UoT's (0,1,2) type numbers.
func readTunAddr(r *bufio.Reader, packet bool) (tunAddr, error) {
	t, err := r.ReadByte()
	if err != nil {
		return tunAddr{}, err
	}
	ip4, ip6, domain := byte(1), byte(4), byte(3)
	if packet {
		ip4, ip6, domain = 0, 1, 2
	}
	var host string
	switch t {
	case ip4:
		var p [4]byte
		if _, err = io.ReadFull(r, p[:]); err == nil {
			host = netip.AddrFrom4(p).String()
		}
	case ip6:
		var p [16]byte
		if _, err = io.ReadFull(r, p[:]); err == nil {
			host = netip.AddrFrom16(p).Unmap().String()
		}
	case domain:
		var n byte
		if n, err = r.ReadByte(); err == nil {
			var p [255]byte
			if _, err = io.ReadFull(r, p[:n]); err == nil {
				host, err = tunHost(string(p[:n]))
			}
		}
	default:
		return tunAddr{}, errTUNWire
	}
	if err != nil {
		return tunAddr{}, err
	}
	var p [2]byte
	if _, err = io.ReadFull(r, p[:]); err != nil {
		return tunAddr{}, err
	}
	return tunAddr{host, binary.BigEndian.Uint16(p[:])}, nil
}

func tunSource(s string) (tunAddr, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return tunAddr{}, err
	}
	h, err = tunHost(h)
	if err != nil {
		return tunAddr{}, err
	}
	num, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return tunAddr{}, err
	}
	a := tunAddr{h, uint16(num)}
	if !a.usable() {
		return tunAddr{}, errTUNWire
	}
	return a, nil
}

func appendTunPacketAddr(p []byte, a tunAddr) []byte {
	if ip, err := netip.ParseAddr(a.host); err == nil {
		if ip.Is4() {
			p = append(p, 0)
		} else {
			p = append(p, 1)
		}
		p = append(p, ip.AsSlice()...)
	} else {
		p = append(p, 2, byte(len(a.host)))
		p = append(p, a.host...)
	}
	return binary.BigEndian.AppendUint16(p, a.port)
}

// Complete both directions before returning, including when the upstream dies
// first, an authenticated client stalls, or a session is explicitly stopped.
func tunDuplex(a, b, stop func()) {
	var once sync.Once
	done := make(chan struct{})
	go func() { defer close(done); b(); once.Do(stop) }()
	a()
	once.Do(stop)
	<-done
}
