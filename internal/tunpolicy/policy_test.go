package tunpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestClosedImport(t *testing.T) {
	for _, s := range []string{`{}`, `{"version":1,"default":"direct","rules":[]}`, `{"version":1,"default":"proxy","rules":[],"Default":"block"}`, `{"version":1,"default":"block","rules":[],"rules":[]}`, `{"version":1,"default":"proxy","rules":[],"path":"x"}`, `{"version":1,"default":"block","rules":null}`, Example() + "{}", strings.Repeat("x", MaxPolicyBytes+1)} {
		if _, e := Parse(s); e == nil {
			t.Fatalf("accepted %.150s", s)
		}
	}
	if _, e := Parse(Example()); e != nil {
		t.Fatal(e)
	}
}
func TestPolicyPrioritySafeFallback(t *testing.T) {
	p := Initial()
	p.Default = "block"
	p.Rules = []Rule{{"domain-guard", "suffix", "example.org", "proxy"}, {"app", "port", "441-444", "direct"}, {"v6", "cidr", "2001:db8::/32", "proxy"}}
	for _, x := range []struct {
		f       Flow
		id, act string
	}{{Flow{"sub.example.org", "203.0.113.1", 443, "tcp", ""}, "domain-guard", "proxy"}, {Flow{"notexample.org", "", 443, "tcp", ""}, "app", "direct"}, {Flow{"", "2001:db8::1", 443, "tcp", ""}, "domain-guard", "block"}, {Flow{"different.org", "2001:db8::1", 80, "udp", ""}, "v6", "proxy"}, {Flow{"different.org", "", 80, "tcp", ""}, "v6", "block"}, {Flow{"a.org", "", 853, "tcp", ""}, "default", "block"}, {Flow{"", "", 53, "udp", ""}, "default", "block"}, {Flow{"", "", 1, "icmp", ""}, "system-protocol", "block"}} {
		d, e := p.Decide(x.f)
		if e != nil || d.Action != x.act || d.ID != x.id {
			t.Fatalf("%+v -> %+v, %v", x, d, e)
		}
	}
}
func TestDNSMayNeverGoDirectOrOverrideDeny(t *testing.T) {
	for _, port := range []int{53, 853} {
		for _, a := range []string{"direct", "proxy", "block"} {
			p := Initial()
			p.Default = "block"
			p.Rules = []Rule{{"dns", "network", "udp", a}}
			d, e := p.Decide(Flow{Port: port, Network: "udp"})
			if e != nil || d.ID != "dns" || a == "block" && d.Action != "block" || a != "block" && d.Action != "proxy" {
				t.Fatal(d, e)
			}
			b, e := Compile(p, 9999, strings.Repeat("a", 64), "192.0.2.1:123")
			if e != nil {
				t.Fatal(e)
			}
			var c map[string]any
			_ = json.Unmarshal(b, &c)
			rr := c["route"].(map[string]any)["rules"].([]any)
			for _, index := range []int{2, 4} {
				r := rr[index].(map[string]any)
				if r["outbound"] == "direct" || a == "block" && r["action"] != "reject" {
					t.Fatal(r)
				}
			}
		}
	}
}
func TestValidationLimitsAndAppRestrictions(t *testing.T) {
	for _, r := range []Rule{{"x", "domain", "*.org", "direct"}, {"x", "cidr", "192.168.0.1/24", "direct"}, {"x", "port", "0", "proxy"}, {"x", "process", "powershell.exe", "direct"}, {"x", "set", "missing", "block"}, {"x", "network", "udp", "fallback"}} {
		p := Initial()
		p.Rules = []Rule{r}
		if p.Validate() == nil {
			t.Fatal(r)
		}
	}
	for _, ep := range []string{"server.example:443", "[fe80::1%eth0]:44", "0.0.0.0:80", "127.0.0.1:80", "[::ffff:192.0.2.2]:80", "224.0.0.1:80"} {
		if e := ValidateBridge(123, strings.Repeat("a", 64), ep); e == nil {
			t.Fatal(ep)
		}
	}
}
func TestCompileNoDirectEscape(t *testing.T) {
	p := Initial()
	raw, e := Compile(p, 23456, strings.Repeat("b", 64), netip.MustParseAddrPort("192.0.2.1:444").String())
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"route_exclude_address", "192.0.2.1", "system_proxy", "urltest", `"type":"direct"`, `"strict_route":true`, `"auto_route":true`, `"stack":"system"`} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatalf("unexpected %s", bad)
		}
	}
	for _, n := range []string{"127.0.0.1", "udp_over_tcp", "fd6a:7367:6667::1/126", "proxy-dns", "local-map"} {
		if !bytes.Contains(raw, []byte(n)) {
			t.Fatalf("missing %s", n)
		}
	}
}
func TestOfficialBinaryCheck(t *testing.T) {
	bin := os.Getenv("SGFG_SINGBOX_CHECK")
	if bin == "" {
		t.Skip("optional fixed upstream binary; config check only (no TUN launch)")
	}
	p, e := Parse(Example())
	if e != nil {
		t.Fatal(e)
	}
	p.Rules = append(p.Rules, Rule{"denyname", "domain", "deny.example", "block"}, Rule{"apps", "process", `C:\Apps\chat.exe`, "proxy"}, Rule{"ports", "port", "1000-1010", "direct"})
	for _, profile := range []Profile{p, Initial(), {Version: 1, Default: "block", Rules: []Rule{}}} {
		b, e := Compile(profile, 20001, strings.Repeat("b", 64), "192.0.2.200:443")
		if e != nil {
			t.Fatal(e)
		}
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		c := exec.CommandContext(ctx, bin, "check", "-c", "stdin")
		c.Stdin = bytes.NewReader(b)
		out, e := c.CombinedOutput()
		stop()
		if e != nil {
			t.Fatalf("sing-box check: %v: %s", e, out)
		}
	}
}
