// Package tunrun runs SGFG's separately installed Windows TUN backend. Its
// firewall policy is independent of sing-box, including when sing-box exits.
package tunrun

import (
	"fmt"
	"net/netip"
)

type layer uint8

const (
	connect layer = iota
	accept
	transport
	packet
	forward
	bind
)

type field uint8

const (
	flags field = iota
	protocol
	remotePort
	remoteIP
	localIP
	localInterface
	nextInterface
	appID
	elevated
	ifIndex
)

type term struct {
	field field
	n     uint64
	ip    netip.Addr
	path  string
}

func eq(f field, n uint64) term       { return term{field: f, n: n} }
func addr(f field, a netip.Addr) term { return term{field: f, ip: a} }
func app(path string) term            { return term{field: appID, path: path} }

type filter struct {
	layer       layer
	is6, permit bool
	name        string
	weight      uint8
	terms       []term
}
type adapter struct {
	luid  uint64
	index uint32
	alias string
	ips   []netip.Addr
}

// Stable order/keys are part of the on-disk WFP recovery contract. Never
// recycle a key for a different product. Adding filters requires an upgrade
// migration; never enumerate/delete arbitrary filters in someone else's layer.
func quarantine() (out []filter) {
	for _, v6 := range []bool{false, true} {
		for _, l := range []layer{connect, accept, transport, packet, forward, bind} {
			f := filter{layer: l, is6: v6, name: "quarantine", weight: 0}
			if l == bind {
				f.name = "disable raw socket creation"
				f.terms = []term{eq(flags, 0x10)}
			}
			out = append(out, f)
		}
	}
	return
}

func activePlan(ep netip.AddrPort, gui, backend string, direct bool, wan, tun adapter) ([]filter, error) {
	if !ep.IsValid() || ep.Port() == 0 || ep.Addr().Is4In6() || ep.Addr().Zone() != "" || !ep.Addr().IsGlobalUnicast() ||
		gui == "" || backend == "" || wan.luid == 0 || tun.luid == 0 || wan.luid == tun.luid || wan.index == 0 || tun.index == 0 || wan.index == tun.index {
		return nil, fmt.Errorf("invalid TUN egress identities")
	}
	var out []filter
	add := func(l layer, v6 bool, name string, weight uint8, terms ...term) {
		out = append(out, filter{l, v6, true, name, weight, terms})
	}
	for _, v6 := range []bool{false, true} {
		for _, l := range []layer{connect, accept, transport, packet} {
			add(l, v6, "local loopback", 14, eq(flags, 1))
		}
	}
	var has4, has6 bool
	for _, ip := range tun.ips {
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
			return nil, fmt.Errorf("non-unicast TUN address")
		}
		is6 := ip.Is6()
		if is6 {
			has6 = true
		} else {
			has4 = true
		}
		for _, l := range []layer{connect, accept, transport, packet} {
			t := []term{eq(localInterface, tun.luid), eq(ifIndex, uint64(tun.index)), addr(localIP, ip)}
			if l == connect {
				t = append(t, eq(nextInterface, tun.luid))
			}
			add(l, is6, "verified TUN interface and source", 13, t...)
		}
	}
	if !has4 || !has6 {
		return nil, fmt.Errorf("both TUN address families required")
	}
	var matched bool
	for _, ip := range wan.ips {
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
			continue
		}
		for _, inTun := range tun.ips {
			if ip == inTun {
				return nil, fmt.Errorf("WAN/TUN source address collision")
			}
		}
		is6 := ip.Is6()
		for _, l := range []layer{connect, transport, packet} {
			t := []term{eq(localInterface, wan.luid), eq(ifIndex, uint64(wan.index)), addr(localIP, ip)}
			if l == connect {
				t = append(t, eq(nextInterface, wan.luid))
			}
			if is6 == ep.Addr().Is6() {
				matched = true
				s := append([]term{}, t...)
				s = append(s, addr(remoteIP, ep.Addr()))
				if l != packet {
					s = append(s, eq(protocol, 17), eq(remotePort, uint64(ep.Port())))
				}
				if l == connect {
					s = append(s, app(gui))
				}
				add(l, is6, "pinned GUI UDP uplink", 12, s...)
			}
			if !direct {
				continue
			}
			if l == packet {
				add(l, is6, "direct physical source (also gated by ALE and transport)", 8, t...)
				continue
			}
			for _, p := range []uint64{6, 17} {
				s := append([]term{}, t...)
				s = append(s, eq(protocol, p))
				if l == connect {
					s = append(s, app(backend), eq(elevated, 1))
				}
				add(l, is6, "compiled direct rule via elevated pinned backend", 8, s...)
			}
			// Applied even when a profile author writes an overly broad direct
			// rule. GUI's exact UDP endpoint outranks this, never the backend.
			for _, p := range []uint64{53, 137, 853, 5353, 5355} {
				s := append([]term{}, t...)
				s = append(s, eq(remotePort, p))
				out = append(out, filter{l, is6, false, "deny physical resolver port", 10, s})
			}
		}
	}
	if !matched {
		return nil, fmt.Errorf("no original WAN source for pinned endpoint")
	}
	return out, nil
}
