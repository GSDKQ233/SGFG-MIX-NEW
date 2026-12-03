package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	tunDoTEndpoint = "1.1.1.1:853"
	tunDoTIdentity = "cloudflare-dns.com"
)

var errTUNDoT = errors.New("TUN 不能通过已认证的 OMHY/DoT 确认 UDP 目标 IP")

// Only for a *connected*, already authenticated UoT flow whose destination is a
// name. It has no source-address field in replies, so a verified numeric peer
// must be fixed first. No net.Dial, net.Resolver, search suffix or hosts lookup.
// Use the very same Cloudflare endpoint as the policy's remote DNS server; no
// resolver fallback. No shared cache: the pin lasts for just this association.
func resolveTUNName(parent context.Context, dial func(string) (net.Conn, error), name string, slots chan struct{}, roots *x509.CertPool) (netip.Addr, error) {
	var zero netip.Addr
	clean, err := tunHost(name)
	if err != nil || clean != name {
		return zero, errTUNDoT
	}
	if err = parent.Err(); err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(parent, 7*time.Second)
	defer cancel()
	select {
	case slots <- struct{}{}:
	default:
		return zero, errTUNDoT
	}
	// HyClient.TCP has no per-call context. A late result must be closed;
	// keep its slot charged until it returns, even if this flow has timed out.
	type result struct {
		c   net.Conn
		err error
	}
	ready := make(chan result)
	go func() {
		c, e := dial(tunDoTEndpoint)
		select {
		case ready <- result{c, e}:
		case <-ctx.Done():
			if c != nil {
				_ = c.Close()
			}
			<-slots
		}
	}()
	var raw net.Conn
	select {
	case <-ctx.Done():
		return zero, errTUNDoT
	case r := <-ready:
		defer func() { <-slots }()
		if r.err != nil || r.c == nil {
			if r.c != nil {
				_ = r.c.Close()
			}
			return zero, errTUNDoT
		}
		raw = r.c
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = raw.SetDeadline(deadline); err != nil {
		return zero, err
	}
	conn := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: tunDoTIdentity, RootCAs: roots})
	if err = conn.HandshakeContext(ctx); err != nil {
		return zero, errTUNDoT
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		qname := name
		visited := map[string]bool{}
		for hop := 0; hop < 8; hop++ {
			if visited[qname] {
				return zero, errTUNDoT
			}
			visited[qname] = true
			ip, next, e := tunDNSQuery(conn, qname, typ)
			if e != nil {
				return zero, e
			}
			if ip.IsValid() {
				return ip, nil
			}
			if next == "" {
				break
			}
			qname = next
			if hop == 7 {
				return zero, errTUNDoT
			}
		}
	}
	return zero, errTUNDoT
}

func tunDNSQuery(c io.ReadWriter, host string, typ dnsmessage.Type) (netip.Addr, string, error) {
	var zero netip.Addr
	qname, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return zero, "", errTUNDoT
	}
	var idBuf [2]byte
	if _, err = rand.Read(idBuf[:]); err != nil {
		return zero, "", err
	}
	id := binary.BigEndian.Uint16(idBuf[:])
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: qname, Type: typ, Class: dnsmessage.ClassINET}}}
	msg, err := q.Pack()
	if err != nil {
		return zero, "", err
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	frame = append(frame, msg...)
	if err = tunWrite(c, frame); err != nil {
		return zero, "", errTUNDoT
	}
	if _, err = io.ReadFull(c, idBuf[:]); err != nil {
		return zero, "", errTUNDoT
	}
	n := int(binary.BigEndian.Uint16(idBuf[:]))
	if n < 12 || n > 16384 {
		return zero, "", errTUNDoT
	}
	p := make([]byte, n)
	if _, err = io.ReadFull(c, p); err != nil {
		return zero, "", errTUNDoT
	}
	// Limit parser work *before* trusting packet-provided section counts.
	if binary.BigEndian.Uint16(p[4:6]) != 1 || binary.BigEndian.Uint16(p[6:8]) > 128 ||
		int(binary.BigEndian.Uint16(p[8:10]))+int(binary.BigEndian.Uint16(p[10:12])) > 128 {
		return zero, "", errTUNDoT
	}
	var r dnsmessage.Message
	if err = r.Unpack(p); err != nil || r.ID != id || !r.Response || r.OpCode != 0 || r.Truncated || r.RCode != dnsmessage.RCodeSuccess || len(r.Questions) != 1 {
		return zero, "", errTUNDoT
	}
	got := r.Questions[0]
	if got.Type != typ || got.Class != dnsmessage.ClassINET || !strings.EqualFold(got.Name.String(), qname.String()) {
		return zero, "", errTUNDoT
	}
	// Only records owned by the question or by its validated CNAME chain
	// qualify. Never take a convenient address from another (or additional) RR.
	seen := map[string]bool{}
	cur := host
	for i := 0; i < 9; i++ {
		if seen[cur] {
			return zero, "", errTUNDoT
		}
		seen[cur] = true
		target := ""
		var choice netip.Addr
		for _, ans := range r.Answers {
			if ans.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(ans.Header.Name.String(), cur+".") {
				continue
			}
			switch v := ans.Body.(type) {
			case *dnsmessage.CNAMEResource:
				alias, e := tunHost(v.CNAME.String())
				if e != nil || target != "" && target != alias {
					return zero, "", errTUNDoT
				}
				target = alias
			case *dnsmessage.AResource:
				v4 := netip.AddrFrom4(v.A)
				if typ == dnsmessage.TypeA && !choice.IsValid() && v4.IsGlobalUnicast() {
					choice = v4
				}
			case *dnsmessage.AAAAResource:
				v6 := netip.AddrFrom16(v.AAAA)
				if typ == dnsmessage.TypeAAAA && !choice.IsValid() && v6.IsGlobalUnicast() && !v6.Is4In6() {
					choice = v6
				}
			}
		}
		if choice.IsValid() {
			if target != "" {
				return zero, "", errTUNDoT
			}
			return choice, "", nil
		}
		if target == "" {
			if cur == host {
				return zero, "", nil
			}
			return zero, cur, nil
		}
		cur = target
	}
	return zero, "", fmt.Errorf("%w: alias depth", errTUNDoT)
}
