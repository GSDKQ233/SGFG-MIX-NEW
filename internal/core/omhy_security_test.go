package core

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"time"

	"github.com/zjl88858/oh-my-hysteria/core/v2/pqc"
	omserver "github.com/zjl88858/oh-my-hysteria/core/v2/server"
	"testing"

	omclient "github.com/zjl88858/oh-my-hysteria/core/v2/client"
)

func TestOMHYSecurityMerge(t *testing.T) {
	pin, other := tls.X25519MLKEM768.String(), tls.SecP384r1MLKEM1024.String()
	for _, tt := range []struct {
		name              string
		floor, node, want OMHYSecurityPolicy
		bad               bool
	}{
		{"defaults", OMHYSecurityPolicy{}, OMHYSecurityPolicy{}, OMHYSecurityPolicy{}, false},
		{"no cert implication", OMHYSecurityPolicy{RequirePQC: true}, OMHYSecurityPolicy{}, OMHYSecurityPolicy{RequirePQC: true}, false},
		{"independent cert lock", OMHYSecurityPolicy{RequireMLDSA: true}, OMHYSecurityPolicy{}, OMHYSecurityPolicy{RequireMLDSA: true}, false},
		{"import cannot weaken floor", OMHYSecurityPolicy{RequireMLDSA: true, PQCGroup: pin}, OMHYSecurityPolicy{}, OMHYSecurityPolicy{RequireMLDSA: true, RequirePQC: true, PQCGroup: pin}, false},
		{"add pin", OMHYSecurityPolicy{RequireMLDSA: true}, OMHYSecurityPolicy{PQCGroup: "x25519mlkem768"}, OMHYSecurityPolicy{RequireMLDSA: true, RequirePQC: true, PQCGroup: pin}, false},
		{"conflicting pin", OMHYSecurityPolicy{PQCGroup: pin}, OMHYSecurityPolicy{PQCGroup: other}, OMHYSecurityPolicy{}, true},
		{"invalid local pin", OMHYSecurityPolicy{PQCGroup: "unknown"}, OMHYSecurityPolicy{RequirePQC: true}, OMHYSecurityPolicy{}, true},
		{"invalid imported pin", OMHYSecurityPolicy{}, OMHYSecurityPolicy{PQCGroup: "X25519"}, OMHYSecurityPolicy{}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.floor.Merge(tt.node)
			if (err != nil) != tt.bad || got != tt.want {
				t.Fatalf("got %+v, %v; want %+v; invalid=%v", got, err, tt.want, tt.bad)
			}
		})
	}
}

func TestOMHYSecuritySurvivesReconnectAndModes(t *testing.T) {
	for _, mode := range []Transport{TransportOMHYDirect, TransportOMHYTurtleor} {
		sel, err := BuildSelection(mode, omhyTestNode())
		if err != nil {
			t.Fatal(err)
		}
		sel.SecurityFloor = OMHYSecurityPolicy{RequirePQC: true, RequireMLDSA: true}
		sel.Node.Security = OMHYSecurityPolicy{PQCGroup: tls.X25519MLKEM768.String()}
		source := omhyConfigSource(context.Background(), sel, &blinkConnFactory{})
		for attempt := 0; attempt < 2; attempt++ {
			cfg, err := source()
			if err != nil {
				t.Fatal(err)
			}
			groups := cfg.QUICConfig.PQCGroup.CurvePreferences(cfg.QUICConfig.RequirePQC)
			if !cfg.QUICConfig.RequirePQC || !cfg.TLSConfig.RequireMLDSA || cfg.TLSConfig.InsecureSkipVerify || len(groups) != 1 || groups[0] != tls.X25519MLKEM768 {
				t.Fatal("immutable floor was not applied")
			}
		}
	}
}

func TestOMHYSecurityRefusesUnverifiedIdentity(t *testing.T) {
	for _, cfg := range []*omclient.Config{nil, {}, {TLSConfig: omclient.TLSConfig{InsecureSkipVerify: true, ServerName: "example.invalid"}}} {
		if _, err := configWithSecurity(Selection{}, cfg); err == nil {
			t.Fatal("unverified identity accepted")
		}
	}
}

// Exercise v1.4.0 on loopback using disposable test trust anchors only. The
// TLS leaf algorithm and KEM pin must fail independently, without retrying a
// weaker policy. Tests never require a deployed server, VPN or public endpoint.
func TestOMHYSecurityLoopbackHandshake(t *testing.T) {
	classic, classicRoots := testOMHYCertificate(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pqCert, pqRoots := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, x509.NewCertPool()
	pqRoots.AddCert(leaf)
	kem1, kem2 := tls.X25519MLKEM768.String(), tls.SecP384r1MLKEM1024.String()
	for _, tc := range []struct {
		name, serverKEM, host string
		cert                  tls.Certificate
		roots                 *x509.CertPool
		policy                OMHYSecurityPolicy
		want                  bool
	}{
		{"MLKEM/classic-leaf", kem1, "127.0.0.1", classic, classicRoots, OMHYSecurityPolicy{PQCGroup: kem1}, true},
		{"MLKEM/MLDSA-leaf", kem1, "127.0.0.1", pqCert, pqRoots, OMHYSecurityPolicy{PQCGroup: kem1, RequireMLDSA: true}, true},
		{"classic-leaf-refused", kem1, "127.0.0.1", classic, classicRoots, OMHYSecurityPolicy{PQCGroup: kem1, RequireMLDSA: true}, false},
		{"no-KEM-downgrade", kem2, "127.0.0.1", pqCert, pqRoots, OMHYSecurityPolicy{PQCGroup: kem1, RequireMLDSA: true}, false},
		{"untrusted-MLDSA", kem1, "127.0.0.1", pqCert, classicRoots, OMHYSecurityPolicy{PQCGroup: kem1, RequireMLDSA: true}, false},
		{"hostname-mismatch", kem1, "wrong.invalid", pqCert, pqRoots, OMHYSecurityPolicy{PQCGroup: kem1, RequireMLDSA: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			group, err := pqc.ParseGroup(tc.serverKEM)
			if err != nil {
				t.Fatal(err)
			}
			server, err := omserver.NewServer(&omserver.Config{Conn: raw, TLSConfig: omserver.TLSConfig{Certificates: []tls.Certificate{tc.cert}}, QUICConfig: omserver.QUICConfig{PQCGroup: group}, Authenticator: omhyTestAuth{}})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); _ = server.Serve() }()
			defer func() {
				server.Close()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Error("server did not stop")
				}
			}()
			cfg, err := configWithSecurity(Selection{SecurityFloor: tc.policy}, &omclient.Config{ServerAddr: raw.LocalAddr(), Auth: "test-auth", TLSConfig: omclient.TLSConfig{ServerName: tc.host, RootCAs: tc.roots}})
			if err != nil {
				t.Fatal(err)
			}
			client, _, err := omclient.NewClient(cfg)
			if client != nil {
				defer client.Close()
			}
			if (err == nil) != tc.want {
				t.Fatalf("connected=%v, want %v: %v", err == nil, tc.want, err)
			}
		})
	}
}
