// Package tunpolicy owns the only configuration accepted by the privileged TUN helper.
// No raw sing-box JSON, paths to files, regexes, scripts, URLs or dialer flags cross that boundary.
package tunpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const Interface = "SGFG-TUN"
const MaxPolicyBytes = 28 * 1024

type Profile struct {
	Version int    `json:"version"`
	Default string `json:"default"`
	Sets    []Set  `json:"sets,omitempty"`
	Rules   []Rule `json:"rules"`
}
type Rule struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Action string `json:"action"`
}
type Set struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"`
	Values []string `json:"values"`
}
type Flow struct {
	Domain  string `json:"domain"`
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Network string `json:"network"`
	Process string `json:"process"`
}
type Decision struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	Reason string `json:"reason"`
}

func Initial() Profile { return Profile{Version: 1, Default: "proxy", Rules: []Rule{}} }

var identifier = regexp.MustCompile("^[a-z][a-z0-9_-]{0,31}$")
var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validDomain(s string) bool {
	if len(s) > 253 || s == "" || s != strings.ToLower(s) {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}
func processPath(s string) bool {
	if len(s) < 7 || len(s) > 260 || s[0] < 'A' || s[0] > 'Z' || s[1:3] != ":\\" || !strings.HasSuffix(strings.ToLower(s), ".exe") {
		return false
	}
	for _, part := range strings.Split(s[3:], "\\") {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".") || strings.ContainsAny(part, `<>:"|?*/`) {
			return false
		}
		for _, r := range part {
			if r < 32 {
				return false
			}
		}
	}
	return true
}
func ports(v string) (int, int, bool) {
	ps := strings.Split(v, "-")
	if len(ps) > 2 {
		return 0, 0, false
	}
	low, e := strconv.Atoi(ps[0])
	if e != nil || strconv.Itoa(low) != ps[0] || low < 1 || low > 65535 {
		return 0, 0, false
	}
	high := low
	if len(ps) == 2 {
		high, e = strconv.Atoi(ps[1])
		if e != nil || strconv.Itoa(high) != ps[1] || high <= low || high > 65535 {
			return 0, 0, false
		}
	}
	return low, high, true
}
func validateTerm(k, v string) bool {
	switch k {
	case "domain", "suffix":
		return validDomain(v)
	case "cidr":
		p, e := netip.ParsePrefix(v)
		return e == nil && p == p.Masked() && p.Addr().Zone() == "" && !p.Addr().Is4In6()
	case "port":
		_, _, ok := ports(v)
		return ok
	case "network":
		return v == "tcp" || v == "udp"
	case "process":
		return processPath(v)
	}
	return false
}

// Walk the small, closed input language before decoding: encoding/json's normal
// last-duplicate-wins and case-insensitive key matching are unsuitable for a policy editor.
func jsonShape(d *json.Decoder, depth int) error {
	if depth > 9 {
		return errors.New("配置嵌套太深")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if delim == '{' {
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := key.(string)
			if !ok || seen[s] || s != strings.ToLower(s) {
				return errors.New("配置包含重复或非标准大小写的字段")
			}
			seen[s] = true
			if e = jsonShape(d, depth+1); e != nil {
				return e
			}
		}
	} else if delim == '[' {
		for d.More() {
			if e = jsonShape(d, depth+1); e != nil {
				return e
			}
		}
	} else {
		return errors.New("无效 JSON")
	}
	_, e = d.Token()
	return e
}
func Parse(raw string) (Profile, error) {
	var p Profile
	if len(raw) == 0 || len(raw) > MaxPolicyBytes {
		return p, errors.New("配置不可为空或超过 28 KiB")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	if e := jsonShape(d, 0); e != nil {
		return p, e
	}
	if _, e := d.Token(); e != io.EOF {
		return p, errors.New("配置末尾有其他内容")
	}
	d = json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&p); e != nil {
		return p, e
	}
	return p, p.Validate()
}
func (p Profile) Validate() error {
	if p.Version != 1 || (p.Default != "proxy" && p.Default != "block") {
		return errors.New("需 version 1 且默认出口只能是 proxy 或 block")
	}
	if p.Rules == nil || len(p.Rules) > 100 || len(p.Sets) > 32 {
		return errors.New("需 rules 数组；最多 100 条规则、32 个集合")
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > MaxPolicyBytes {
		return errors.New("配置过大")
	}
	sets := map[string]bool{}
	ids := map[string]bool{}
	n := 0
	for _, s := range p.Sets {
		if !identifier.MatchString(s.ID) || sets[s.ID] || len(s.Values) == 0 || len(s.Values) > 64 {
			return errors.New("集合名重复、无效或集合大小不合规")
		}
		sets[s.ID] = true
		seen := map[string]bool{}
		for _, v := range s.Values {
			if seen[v] || !validateTerm(s.Kind, v) {
				return fmt.Errorf("集合 %s 有无效或重复的值", s.ID)
			}
			seen[v] = true
		}
	}
	for _, r := range p.Rules {
		if !identifier.MatchString(r.ID) || ids[r.ID] || (r.Action != "proxy" && r.Action != "direct" && r.Action != "block") {
			return errors.New("无效或重复的规则 ID / 动作")
		}
		ids[r.ID] = true
		if r.Kind == "set" {
			if !sets[r.Value] {
				return fmt.Errorf("规则 %s 引用未知集合", r.ID)
			}
			_, vs := p.terms(r)
			n += len(vs)
		} else if !validateTerm(r.Kind, r.Value) {
			return fmt.Errorf("规则 %s 的条件无效", r.ID)
		} else {
			n++
		}
	}
	if n > 384 {
		return errors.New("规则集合展开后超过 384 个条件")
	}
	return nil
}
func (p Profile) terms(r Rule) (string, []string) {
	if r.Kind == "set" {
		for _, s := range p.Sets {
			if s.ID == r.Value {
				return s.Kind, s.Values
			}
		}
	}
	return r.Kind, []string{r.Value}
}
func (p Profile) HasDirect() bool {
	for _, r := range p.Rules {
		if r.Action == "direct" {
			return true
		}
	}
	return false
}
func (p Profile) HasProcess() bool {
	for _, r := range p.Rules {
		k, _ := p.terms(r)
		if k == "process" {
			return true
		}
	}
	return false
}
func (p Profile) JSON() string { b, _ := json.MarshalIndent(p, "", "  "); return string(b) }
func (p Profile) Decide(f Flow) (Decision, error) {
	if e := p.Validate(); e != nil {
		return Decision{}, e
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f.Domain)), ".")
	ip, e := netip.ParseAddr(f.IP)
	if f.Network != "tcp" && f.Network != "udp" {
		return Decision{"system-protocol", "block", "只支持 TCP / UDP"}, nil
	}
	if f.Port < 1 || f.Port > 65535 || host != "" && !validDomain(host) || f.IP != "" && (e != nil || ip.Zone() != "" || ip.Is4In6()) {
		return Decision{}, errors.New("预览流量参数无效")
	}
	if f.Port == 53 || f.Port == 853 {
		id, action := "default", p.Default
		for _, r := range p.Rules {
			k, vs := p.terms(r)
			if k == "domain" || k == "suffix" {
				continue
			}
			ok := false
			for _, v := range vs {
				switch k {
				case "cidr":
					pr, _ := netip.ParsePrefix(v)
					ok = pr.Contains(ip)
				case "port":
					a, b, _ := ports(v)
					ok = f.Port >= a && f.Port <= b
				case "network":
					ok = f.Network == v
				case "process":
					ok = strings.EqualFold(f.Process, v)
				}
				if ok {
					break
				}
			}
			if ok {
				id, action = r.ID, r.Action
				break
			}
		}
		if action == "block" {
			return Decision{id, "block", "DNS 传输被规则或默认动作拒绝"}, nil
		}
		if f.Port == 53 {
			return Decision{id, "proxy", "系统 DNS 接管；查询名另按域名规则，绝不使用直连解析"}, nil
		}
		return Decision{id, "proxy", "加密 DNS 目的端口只准经代理"}, nil
	}
	if f.Port == 5353 || f.Port == 5355 || f.Port == 137 {
		return Decision{"system-discovery", "block", "禁止多播/局域网名称发现外发"}, nil
	}
	for _, r := range p.Rules {
		k, vs := p.terms(r)
		missing := (k == "domain" || k == "suffix") && host == "" || k == "process" && f.Process == "" || k == "cidr" && !ip.IsValid()
		if missing && r.Action != "direct" {
			return Decision{r.ID, "block", "缺少判断本条保护规则所需的信息，不尝试后续直连"}, nil
		}
		for _, v := range vs {
			match := false
			switch k {
			case "domain":
				match = host == v
			case "suffix":
				match = host == v || strings.HasSuffix(host, "."+v)
			case "cidr":
				pr, _ := netip.ParsePrefix(v)
				match = pr.Contains(ip)
			case "port":
				a, b, _ := ports(v)
				match = f.Port >= a && f.Port <= b
			case "network":
				match = f.Network == v
			case "process":
				match = strings.EqualFold(f.Process, v)
			}
			if match {
				return Decision{r.ID, r.Action, "按顺序首条命中"}, nil
			}
		}
	}
	return Decision{"default", p.Default, "未命中，使用显式默认动作"}, nil
}
func ValidateBridge(port int, secret, endpoint string) error {
	if port < 1 || port > 65535 || len(secret) != 64 {
		return errors.New("本机专用通道参数无效")
	}
	for _, c := range []byte(secret) {
		if !bytes.ContainsRune([]byte("0123456789abcdef"), rune(c)) {
			return errors.New("通道凭据格式不符")
		}
	}
	ep, e := netip.ParseAddrPort(endpoint)
	if e != nil || ep.Port() == 0 || ep.Addr().Zone() != "" || !ep.Addr().IsGlobalUnicast() || ep.Addr().Is4In6() {
		return errors.New("上游必须是明确的 IPv4/IPv6 单播地址与端口")
	}
	return nil
}
