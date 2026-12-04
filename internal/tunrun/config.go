package tunrun

import (
	"encoding/json"
	"errors"
	"net/netip"
	"unicode"
)

var halfDefaults = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"), netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}

// Called ONLY on tunpolicy.Compile output. Validate privileged settings again:
// an upstream/renderer change must not quietly activate global Windows changes.
func bindCompiled(cfg []byte, alias string, wantDirect bool) ([]byte, error) {
	var top map[string]json.RawMessage
	if e := json.Unmarshal(cfg, &top); e != nil {
		return nil, e
	}
	var in []struct {
		Type   string
		Name   string `json:"interface_name"`
		Stack  string
		Auto   *bool `json:"auto_route"`
		Strict *bool `json:"strict_route"`
	}
	if e := json.Unmarshal(top["inbounds"], &in); e != nil {
		return nil, e
	}
	if len(in) != 1 || in[0].Type != "tun" || in[0].Name != "SGFG-TUN" || in[0].Stack != "gvisor" || in[0].Auto == nil || *in[0].Auto || in[0].Strict == nil || *in[0].Strict {
		return nil, errors.New("unsafe privileged backend settings: SGFG owns all TUN routes and firewall state")
	}
	if alias == "" || len([]rune(alias)) > 256 {
		return nil, errors.New("invalid original interface alias")
	}
	for _, r := range alias {
		if unicode.IsControl(r) {
			return nil, errors.New("invalid original interface alias")
		}
	}
	var out []map[string]json.RawMessage
	if e := json.Unmarshal(top["outbounds"], &out); e != nil {
		return nil, e
	}
	var directCnt, proxyCnt int
	for _, v := range out {
		var tag, typ string
		if e := json.Unmarshal(v["tag"], &tag); e != nil {
			return nil, e
		}
		if e := json.Unmarshal(v["type"], &typ); e != nil {
			return nil, e
		}
		switch {
		case tag == "direct" && typ == "direct":
			directCnt++
			if _, exists := v["bind_interface"]; exists {
				return nil, errors.New("refusing caller-chosen outbound interface")
			}
			v["bind_interface"], _ = json.Marshal(alias)
		case tag == "proxy" && typ == "socks":
			proxyCnt++
		default:
			return nil, errors.New("unexpected privileged outbound")
		}
	}
	if proxyCnt != 1 || directCnt > 1 || (directCnt == 1) != wantDirect {
		return nil, errors.New("unexpected compiled direct/proxy outlets")
	}
	top["outbounds"], _ = json.Marshal(out)
	return json.Marshal(top)
}
