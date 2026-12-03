package tunpolicy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Internal sing-box v1.14.7 schema. Runtime parameters come only from the authenticated helper pipe.
type obj = map[string]any

func field(kind, value string) obj {
	switch kind {
	case "domain":
		return obj{"domain": []string{value}}
	case "suffix":
		return obj{"domain_suffix": []string{value}}
	case "cidr":
		return obj{"ip_cidr": []string{value}}
	case "process":
		return obj{"process_path": []string{value}}
	case "network":
		return obj{"network": value}
	case "port":
		lo, hi, _ := ports(value)
		if lo == hi {
			return obj{"port": lo}
		}
		return obj{"port_range": []string{fmt.Sprintf("%d:%d", lo, hi)}}
	}
	panic("unvalidated rule")
}
func withAction(m obj, a string) obj {
	if a == "block" {
		m["action"] = "reject"
		m["method"] = "drop"
	} else {
		m["action"] = "route"
		m["outbound"] = a
	}
	return m
}
func Compile(p Profile, port int, secret, endpoint string) ([]byte, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if e := ValidateBridge(port, secret, endpoint); e != nil {
		return nil, e
	}
	// No sniff-based inference: an SNI claimed by an application is not permission
	// to route an arbitrary literal IP directly. DNS FakeIP retains the requested name.
	rules := []obj{withAction(obj{"port": []int{5353, 5355, 137}}, "block"), withAction(obj{"network": []string{"tcp", "udp"}, "invert": true}, "block")}
	// DNS is a control plane. First-match port/network/real IP/process policy may explicitly block it.
	// Never let a DIRECT DNS rule escape locally; no unconditional DNS bypass for default:block.
	for _, port := range []int{53, 853} {
		for _, r := range p.Rules {
			k, vs := p.terms(r)
			if k == "domain" || k == "suffix" {
				continue
			}
			var ors []obj
			for _, v := range vs {
				ors = append(ors, field(k, v))
			}
			cond := ors[0]
			if len(ors) > 1 {
				cond = obj{"type": "logical", "mode": "or", "rules": ors}
			}
			rule := obj{"type": "logical", "mode": "and", "rules": []obj{{"port": port}, cond}}
			rules = append(rules, dnsAction(rule, port, r.Action))
		}
		rules = append(rules, dnsAction(obj{"port": port}, port, p.Default))
	}
	dnsRules := []obj{}
	for _, r := range p.Rules {
		k, vs := p.terms(r)
		if k != "domain" && k != "suffix" {
			continue
		}
		match := obj{}
		if k == "domain" {
			match["domain"] = vs
		} else {
			match["domain_suffix"] = vs
		}
		if r.Action == "block" {
			match["action"] = "reject"
			dnsRules = append(dnsRules, match)
		} else {
			a := obj{}
			for key, v := range match {
				a[key] = v
			}
			a["query_type"] = []string{"A", "AAAA"}
			a["action"] = "route"
			a["server"] = "local-map"
			dnsRules = append(dnsRules, a)
			match["action"] = "route"
			match["server"] = "proxy-dns"
			dnsRules = append(dnsRules, match)
		}
	}
	dnsRules = append(dnsRules, obj{"query_type": []string{"A", "AAAA"}, "action": "route", "server": "local-map"})
	for _, r := range p.Rules {
		k, vs := p.terms(r)
		if r.Action != "direct" {
			var known obj
			switch k {
			case "domain", "suffix":
				known = obj{"domain_regex": []string{".+"}}
			case "cidr":
				known = obj{"ip_cidr": []string{"0.0.0.0/0", "::/0"}}
			case "process":
				known = obj{"process_path_regex": []string{".+"}}
			}
			if known != nil {
				known["invert"] = true
				rules = append(rules, withAction(known, "block"))
			}
		}
		if len(vs) == 1 {
			rules = append(rules, withAction(field(k, vs[0]), r.Action))
		} else {
			anyOf := []obj{}
			for _, v := range vs {
				anyOf = append(anyOf, field(k, v))
			}
			rules = append(rules, withAction(obj{"type": "logical", "mode": "or", "rules": anyOf}, r.Action))
		}
	}
	// A real unconditional reject is required for a block default; no legacy block outbound in 1.14.
	if p.Default == "block" {
		rules = append(rules, withAction(obj{}, "block"))
	}
	outs := []obj{{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": port, "version": "5", "username": "sgfg", "password": secret, "udp_over_tcp": obj{"enabled": true, "version": 2}}}
	if p.HasDirect() {
		outs = append(outs, obj{"type": "direct", "tag": "direct", "domain_resolver": "proxy-dns"})
	}
	conf := obj{
		"log":       obj{"disabled": true},
		"dns":       obj{"servers": []obj{{"type": "fakeip", "tag": "local-map", "inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"}, {"type": "tls", "tag": "proxy-dns", "server": "1.1.1.1", "server_port": 853, "tls": obj{"enabled": true, "server_name": "cloudflare-dns.com"}, "detour": "proxy"}}, "rules": dnsRules, "final": "proxy-dns"},
		"inbounds":  []obj{{"type": "tun", "tag": "capture", "interface_name": Interface, "address": []string{"172.31.254.1/30", "fd6a:7367:6667::1/126"}, "auto_route": false, "strict_route": false, "dns_mode": "native", "dns_address": []string{"172.31.254.2", "fd6a:7367:6667::2"}, "stack": "gvisor", "mtu": 1400}},
		"outbounds": outs, "route": obj{"rules": rules, "final": "proxy", "default_domain_resolver": "proxy-dns", "auto_detect_interface": true, "find_process": p.HasProcess()},
	}
	return json.Marshal(conf)
}
func dnsAction(m obj, port int, action string) obj {
	if action == "block" {
		return withAction(m, "block")
	}
	if port == 53 {
		m["action"] = "hijack-dns"
		return m
	}
	return withAction(m, "proxy")
}
func Example() string {
	p := Initial()
	p.Sets = []Set{{ID: "lan", Kind: "cidr", Values: []string{"192.168.0.0/16", "fd00::/8"}}}
	p.Rules = []Rule{{ID: "lan-explicit", Kind: "set", Value: "lan", Action: "direct"}, {ID: "news", Kind: "suffix", Value: "example.org", Action: "proxy"}, {ID: "deny-udp", Kind: "network", Value: "udp", Action: "block"}}
	return strings.TrimSpace(p.JSON())
}
