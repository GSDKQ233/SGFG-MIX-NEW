//go:build windows && amd64

package tunrun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"sgfg-ng/internal/tunpolicy"
)

// Pinned upstream sing-tun computes the Wintun adapter GUID from the bytes
// MD5("wintun" + interfaceName), interpreted as a native GUID. This is an
// identifier, not a cryptographic authentication mechanism. Creation requires
// admin privilege; never attach to an interface that existed before spawn.
var expectedWintun = mustGUID("194b293d-6e93-58b3-d546-5bb74442d61c")
var v4TUN = netip.MustParseAddr("172.31.254.1")
var v6TUN = netip.MustParseAddr("fd6a:7367:6667::1")

func rows() ([]windows.MibIfRow2, error) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &table); err != nil {
		return nil, err
	}
	if table == nil {
		return nil, errors.New("missing interface table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > 65536 {
		return nil, errors.New("invalid interface table count")
	}
	return append([]windows.MibIfRow2(nil), unsafe.Slice(&table.Table[0], int(table.NumEntries))...), nil
}
func lookupTun() (windows.MibIfRow2, bool, error) {
	list, err := rows()
	if err != nil {
		return windows.MibIfRow2{}, false, err
	}
	for _, r := range list {
		if strings.EqualFold(windows.UTF16ToString(r.Alias[:]), tunpolicy.Interface) || r.InterfaceGuid == expectedWintun {
			if r.InterfaceGuid != expectedWintun || !strings.EqualFold(windows.UTF16ToString(r.Alias[:]), tunpolicy.Interface) {
				return r, true, errors.New("TUN adapter alias/GUID collision")
			}
			return r, true, nil
		}
	}
	return windows.MibIfRow2{}, false, nil
}
func sourceIPs(index uint32) ([]netip.Addr, error) {
	n, e := net.InterfaceByIndex(int(index))
	if e != nil {
		return nil, e
	}
	ips, e := n.Addrs()
	if e != nil {
		return nil, e
	}
	var out []netip.Addr
	for _, ip := range ips {
		p, e := netip.ParsePrefix(ip.String())
		if e != nil {
			continue
		}
		a := p.Addr().Unmap()
		if a.IsGlobalUnicast() {
			out = append(out, a)
		}
	}
	if len(out) > 64 {
		return nil, errors.New("too many unicast addresses on original interface")
	}
	return out, nil
}
func physical(ep netip.Addr) (adapter, error) {
	var sa windows.Sockaddr
	if ep.Is4() {
		sa = &windows.SockaddrInet4{Addr: ep.As4()}
	} else {
		sa = &windows.SockaddrInet6{Addr: ep.As16()}
	}
	var idx uint32
	if e := windows.GetBestInterfaceEx(sa, &idx); e != nil {
		return adapter{}, e
	}
	r := windows.MibIfRow2{InterfaceIndex: idx}
	if e := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &r); e != nil {
		return adapter{}, e
	}
	// Do not silently run on top of another tunnel, a loopback route or virtual
	// switch. Nonstandard setups can be enabled only after separate acceptance.
	if r.OperStatus != windows.IfOperStatusUp || r.InterfaceLuid == 0 || r.InterfaceAndOperStatusFlags&1 == 0 || (r.Type != 6 && r.Type != 71 && r.Type != 243 && r.Type != 244) {
		return adapter{}, fmt.Errorf("endpoint route is not an active hardware Ethernet/Wi-Fi/WWAN uplink")
	}
	ips, e := sourceIPs(idx)
	if e != nil {
		return adapter{}, e
	}
	for _, ip := range ips {
		if ip == v4TUN || ip == v6TUN {
			return adapter{}, errors.New("TUN address collides with original uplink")
		}
	}
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		used := false
		for _, ip := range ips {
			if ip.Is6() == (family == windows.AF_INET6) {
				used = true
			}
		}
		if !used {
			continue
		}
		row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: r.InterfaceLuid}
		if e := windows.GetIpInterfaceEntry(&row); e != nil {
			return adapter{}, e
		}
		if row.WeakHostSend != 0 || row.WeakHostReceive != 0 || row.ForwardingEnabled != 0 {
			return adapter{}, errors.New("original uplink has forwarding/weak-host enabled; settings were not changed")
		}
	}
	return adapter{luid: r.InterfaceLuid, index: idx, alias: windows.UTF16ToString(r.Alias[:]), ips: ips}, nil
}
func readyTun() (adapter, bool, error) {
	r, found, e := lookupTun()
	if e != nil || !found {
		return adapter{}, false, e
	}
	if r.InterfaceLuid == 0 || r.InterfaceAndOperStatusFlags&1 != 0 || r.Type != 53 {
		return adapter{}, false, errors.New("unexpected TUN adapter identity/type")
	}
	if r.OperStatus != windows.IfOperStatusUp {
		return adapter{}, false, nil
	}
	ips, e := sourceIPs(r.InterfaceIndex)
	if e != nil {
		return adapter{}, false, e
	}
	v4, v6 := false, false
	for _, ip := range ips {
		switch ip {
		case v4TUN:
			v4 = true
		case v6TUN:
			v6 = true
		default:
			return adapter{}, false, errors.New("unexpected addresses on new TUN adapter")
		}
	}
	if !v4 || !v6 {
		return adapter{}, false, nil
	}
	return adapter{luid: r.InterfaceLuid, index: r.InterfaceIndex, alias: tunpolicy.Interface, ips: []netip.Addr{v4TUN, v6TUN}}, true, nil
}
