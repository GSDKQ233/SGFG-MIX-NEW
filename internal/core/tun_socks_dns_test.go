package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func tunResolverFixture(t *testing.T, certName string, reply func(dnsmessage.Message) dnsmessage.Message) (*x509.CertPool, func(string) (net.Conn, error)) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "loopback test cert"}, DNSNames: []string{certName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	dial := func(a string) (net.Conn, error) {
		if a != tunDoTEndpoint {
			return nil, errors.New("unexpected resolver destination")
		}
		c, s := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer s.Close()
			secure := tls.Server(s, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13})
			if e := secure.Handshake(); e != nil {
				return
			}
			if secure.ConnectionState().ServerName != tunDoTIdentity {
				t.Error("incorrect TLS identity")
				return
			}
			for {
				var length [2]byte
				if _, e := io.ReadFull(secure, length[:]); e != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(length[:]))
				if n < 12 || n > 2048 {
					return
				}
				wire := make([]byte, n)
				if _, e := io.ReadFull(secure, wire); e != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(wire) != nil || len(q.Questions) != 1 {
					return
				}
				r := reply(q)
				out, e := r.Pack()
				if e != nil {
					return
				}
				frame := binary.BigEndian.AppendUint16(nil, uint16(len(out)))
				frame = append(frame, out...)
				if tunWrite(secure, frame) != nil {
					return
				}
			}
		}()
		t.Cleanup(func() { _ = c.Close(); <-done })
		return c, nil
	}
	return roots, dial
}
func tsDNSOK(q dnsmessage.Message) dnsmessage.Message {
	return dnsmessage.Message{Header: dnsmessage.Header{Response: true, ID: q.ID, RCode: dnsmessage.RCodeSuccess}, Questions: q.Questions}
}
func tsDNSHeader(s string, t dnsmessage.Type) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(s + "."), Class: dnsmessage.ClassINET, Type: t, TTL: 12}
}
func tsDNS4(s string, a [4]byte) dnsmessage.Resource {
	return dnsmessage.Resource{Header: tsDNSHeader(s, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: a}}
}
func TestTUNDoTLiteralThroughOMHYAndAuthenticatedAnswer(t *testing.T) {
	roots, dial := tunResolverFixture(t, tunDoTIdentity, func(q dnsmessage.Message) dnsmessage.Message {
		r := tsDNSOK(q)
		r.Answers = []dnsmessage.Resource{tsDNS4("unrelated.invalid", [4]byte{192, 0, 2, 99}), {Header: tsDNSHeader("game.invalid", dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.invalid.")}}, tsDNS4("alias.invalid", [4]byte{192, 0, 2, 7})}
		return r
	})
	ip, e := resolveTUNName(context.Background(), dial, "game.invalid", make(chan struct{}, 1), roots)
	if e != nil || ip.String() != "192.0.2.7" {
		t.Fatal(ip, e)
	}
}
func TestTUNDoTAAAAAndWrongIdentity(t *testing.T) {
	for _, test := range []struct {
		name, cert string
		want       bool
	}{{"aaaa", tunDoTIdentity, true}, {"wrong-certificate", "not-our-resolver.invalid", false}} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			roots, dial := tunResolverFixture(t, test.cert, func(q dnsmessage.Message) dnsmessage.Message {
				calls.Add(1)
				r := tsDNSOK(q)
				if q.Questions[0].Type == dnsmessage.TypeAAAA {
					v := netip.MustParseAddr("2001:db8::73").As16()
					r.Answers = []dnsmessage.Resource{{Header: tsDNSHeader("game.invalid", dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: v}}}
				}
				return r
			})
			ip, e := resolveTUNName(context.Background(), dial, "game.invalid", make(chan struct{}, 1), roots)
			if test.want && (e != nil || ip.String() != "2001:db8::73" || calls.Load() != 2) {
				t.Fatal(ip, e, calls.Load())
			}
			if !test.want && (e == nil || ip.IsValid() || calls.Load() != 0) {
				t.Fatal("unverified resolver was trusted", ip, e, calls.Load())
			}
		})
	}
}
func TestTUNDoTRejectsMismatchedIDAndExhaustion(t *testing.T) {
	roots, dial := tunResolverFixture(t, tunDoTIdentity, func(q dnsmessage.Message) dnsmessage.Message {
		r := tsDNSOK(q)
		r.ID++
		r.Answers = []dnsmessage.Resource{tsDNS4("game.invalid", [4]byte{192, 0, 2, 1})}
		return r
	})
	if _, e := resolveTUNName(context.Background(), dial, "game.invalid", make(chan struct{}, 1), roots); e == nil {
		t.Fatal("wrong response ID trusted")
	}
	s := make(chan struct{}, 1)
	s <- struct{}{}
	if _, e := resolveTUNName(context.Background(), func(string) (net.Conn, error) { t.Fatal("exhausted resolver dialled"); return nil, nil }, "game.invalid", s, roots); e == nil {
		t.Fatal("resolver budget ignored")
	}
}
