package tunrun

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

var wanTest = adapter{luid: 7, index: 2, alias: "Ethernet 4", ips: []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8:0:1::2")}}
var tunTest = adapter{luid: 41, index: 9, alias: "SGFG-TUN", ips: []netip.Addr{netip.MustParseAddr("172.31.254.1"), netip.MustParseAddr("fd6a:7367:6667::1")}}

func bundle(t *testing.T, s string, direct bool) []filter {
	t.Helper()
	p, e := activePlan(netip.MustParseAddrPort(s), "gui", "official engine", direct, wanTest, tunTest)
	if e != nil {
		t.Fatal(e)
	}
	return append(quarantine(), p...)
}

type sample struct {
	is6                                       bool
	app                                       string
	src, dst                                  netip.Addr
	proto, port, luid, idx, next, flag, admin uint64
}

func (f filter) matches(x sample) bool {
	if f.is6 != x.is6 {
		return false
	}
	for _, t := range f.terms {
		var n uint64
		switch t.field {
		case flags:
			if x.flag&t.n != t.n {
				return false
			}
			continue
		case localIP:
			if t.ip != x.src {
				return false
			}
			continue
		case remoteIP:
			if t.ip != x.dst {
				return false
			}
			continue
		case appID:
			if t.path != x.app {
				return false
			}
			continue
		case protocol:
			n = x.proto
		case remotePort:
			n = x.port
		case localInterface:
			n = x.luid
		case nextInterface:
			n = x.next
		case ifIndex:
			n = x.idx
		case elevated:
			n = x.admin
		}
		if n != t.n {
			return false
		}
	}
	return true
}
func pass(fs []filter, x sample, l layer) bool {
	best := -1
	ok := false
	for _, f := range fs {
		if f.layer == l && f.matches(x) && int(f.weight) > best {
			best = int(f.weight)
			ok = f.permit
		}
	}
	return ok
}
func leaves(fs []filter, x sample) bool {
	return pass(fs, x, connect) && pass(fs, x, transport) && pass(fs, x, packet)
}
func TestModeledOutboundAuthorization(t *testing.T) {
	for _, endpoint := range []string{"203.0.113.11:443", "[2001:db8:abcd::1]:443", "203.0.113.11:53"} {
		t.Run(endpoint, func(t *testing.T) {
			ep := netip.MustParseAddrPort(endpoint)
			i := 0
			if ep.Addr().Is6() {
				i = 1
			}
			x := sample{is6: i == 1, app: "gui", src: wanTest.ips[i], dst: ep.Addr(), proto: 17, port: uint64(ep.Port()), luid: wanTest.luid, idx: uint64(wanTest.index), next: wanTest.luid}
			indirect := bundle(t, endpoint, false)
			direct := bundle(t, endpoint, true)
			ck := func(name string, fs []filter, p sample, want bool) {
				t.Helper()
				if got := leaves(fs, p); got != want {
					t.Fatalf("%s: got %v", name, got)
				}
			}
			ck("exact uplink", indirect, x, true)
			ck("exact after explicit split", direct, x, true)
			ck("crash removes every exception", quarantine(), x, false)
			a := x
			a.app = "browser"
			ck("another process using endpoint", direct, a, false)
			a = x
			a.port++
			ck("wrong port", direct, a, false)
			a = x
			a.dst = a.dst.Next()
			ck("wrong IP", direct, a, false)
			a = x
			a.proto = 6
			ck("TCP imitation", direct, a, false)
			a = x
			a.luid++
			ck("new adapter", direct, a, false)
			a = x
			a.idx++
			ck("wrong packet interface index", direct, a, false)
			a = x
			a.next++
			ck("wrong actual next hop", direct, a, false)
			a = x
			a.app = "official engine"
			a.dst = a.dst.Next()
			a.port = 8443
			a.proto = 6
			ck("non-admin backend not whitelisted", direct, a, false)
			a.admin = 1
			ck("engine does not have direct privileges for proxy-only profile", indirect, a, false)
			ck("explicit direct interpreted by trusted engine", direct, a, true)
			for _, port := range []uint64{53, 853, 137, 5353, 5355} {
				a.port = port
				ck("physical resolver denied", direct, a, false)
			}
			a = x
			a.app = "browser"
			a.src = tunTest.ips[i]
			a.idx = uint64(tunTest.index)
			a.luid = tunTest.luid
			a.next = tunTest.luid
			ck("app enters verified TUN", indirect, a, true)
			a.idx = uint64(wanTest.index)
			if pass(direct, a, packet) {
				t.Fatal("TUN source leaking onto physical packet path")
			}
			a = x
			a.app = "browser"
			a.flag = 1
			ck("local loopback", indirect, a, true)
			if pass(direct, x, forward) || pass(direct, x, accept) {
				t.Fatal("unsolicited physical inbound/forwarded flow permitted")
			}
		})
	}
}
func TestPlannerFailClosed(t *testing.T) {
	ep := netip.MustParseAddrPort("203.0.113.8:443")
	for _, s := range []string{"0.0.0.0:443", "127.0.0.1:22", "[ff02::1]:3", "[::ffff:192.0.2.3]:88", "[fe80::1%12]:20", "192.0.2.1:0"} {
		if _, e := activePlan(netip.MustParseAddrPort(s), "gui", "sb", true, wanTest, tunTest); e == nil {
			t.Error("invalid endpoint", s)
		}
	}
	for _, a := range []adapter{wanTest, {luid: 41, index: 0, ips: tunTest.ips}, {luid: 41, index: 2, ips: tunTest.ips}, {luid: 41, index: 9, ips: wanTest.ips}, {luid: 41, index: 9, ips: tunTest.ips[:1]}} {
		if _, e := activePlan(ep, "g", "s", true, wanTest, a); e == nil {
			t.Error("bad TUN identity accepted", a)
		}
	}
	for _, f := range quarantine() {
		if f.permit {
			t.Fatal("persistent permit", f)
		}
	}
	for _, f := range bundle(t, ep.String(), true) {
		seen := map[field]bool{}
		for _, v := range f.terms {
			if seen[v.field] {
				t.Fatal("duplicate WFP field", f)
			}
			seen[v.field] = true
		}
	}
}
func TestRoutesNoSplitHoles(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "127.255.255.255", "128.0.0.0", "255.255.255.255", "::", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "8000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
		n := 0
		for _, p := range halfDefaults {
			if p.Bits() != 1 {
				t.Fatal("unexpected override", p)
			}
			if p.Contains(netip.MustParseAddr(ip)) {
				n++
			}
		}
		if n != 1 {
			t.Fatal("coverage", ip, n)
		}
	}
}
func TestBindOnlySGFGCompiledSettings(t *testing.T) {
	base := `{"inbounds":[{"type":"tun","interface_name":"SGFG-TUN","stack":"gvisor","auto_route":false,"strict_route":false}],"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","password":"test"}`
	full := base + `,{"type":"direct","tag":"direct"}]}`
	cfg, e := bindCompiled([]byte(full), "Ethernet 2", true)
	if e != nil {
		t.Fatal(e)
	}
	var got struct{ Outbounds []map[string]string }
	if e := json.Unmarshal(cfg, &got); e != nil {
		t.Fatal(e)
	}
	if got.Outbounds[1]["bind_interface"] != "Ethernet 2" || got.Outbounds[0]["bind_interface"] != "" || got.Outbounds[0]["password"] != "test" {
		t.Fatal("trusted interface binding changed unrelated fields")
	}
	if _, e = bindCompiled([]byte(base+`]}`), "Ethernet 2", false); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{
		strings.Replace(full, `"auto_route":false`, `"auto_route":true`, 1),
		strings.Replace(full, `"strict_route":false`, `"strict_route":true`, 1),
		strings.Replace(full, `"gvisor"`, `"system"`, 1),
		strings.Replace(full, `"tag":"direct"`, `"tag":"direct","bind_interface":"user input"`, 1),
		strings.Replace(full, `"type":"direct"`, `"type":"http"`, 1),
	} {
		if _, e := bindCompiled([]byte(bad), "Ethernet", true); e == nil {
			t.Fatal("insecure backend compiled settings accepted")
		}
	}
	if _, e := bindCompiled([]byte(full), "malformed\nalias", true); e == nil {
		t.Fatal("control in alias")
	}
	if _, e := bindCompiled([]byte(full), "Ethernet", false); e == nil {
		t.Fatal("unrequested direct")
	}
}
