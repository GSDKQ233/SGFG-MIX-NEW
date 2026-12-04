//go:build windows && amd64

package tunrun

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IP Helper creates active, interface-scoped routes, never persistent-store
// records. Do not use sing-tun auto_route: its interface monitor can disable
// WeakHostSend on other people's network adapters (sing-tun/dcdf1d3ba7de).
var iphelper = windows.NewLazySystemDLL("iphlpapi.dll")

func socket(a netip.Addr) (r windows.RawSockaddrInet) {
	if a.Is4() {
		p := (*windows.RawSockaddrInet4)(unsafe.Pointer(&r))
		p.Family = windows.AF_INET
		p.Addr = a.As4()
	} else {
		p := (*windows.RawSockaddrInet6)(unsafe.Pointer(&r))
		p.Family = windows.AF_INET6
		p.Addr = a.As16()
	}
	return
}
func routeChange(proc string, row *windows.MibIpForwardRow2) error {
	p := iphelper.NewProc(proc)
	if e := p.Find(); e != nil {
		return e
	}
	ret, _, _ := p.Call(uintptr(unsafe.Pointer(row)))
	if ret != 0 {
		return fmt.Errorf("%s: %w", proc, syscall.Errno(ret))
	}
	return nil
}
func (s *Session) addRoutes(t adapter) error {
	for _, p := range halfDefaults {
		gateway := v4TUN.Next()
		if p.Addr().Is6() {
			gateway = v6TUN.Next()
		}
		row := windows.MibIpForwardRow2{}
		init := iphelper.NewProc("InitializeIpForwardEntry")
		if e := init.Find(); e != nil {
			return e
		}
		init.Call(uintptr(unsafe.Pointer(&row)))
		row.InterfaceLuid = t.luid
		row.DestinationPrefix = windows.IpAddressPrefix{Prefix: socket(p.Addr()), PrefixLength: uint8(p.Bits())}
		row.NextHop = socket(gateway)
		row.Metric = 0
		row.Protocol = windows.MIB_IPPROTO_NETMGMT
		row.SitePrefixLength = 0
		row.Loopback = 0
		row.AutoconfigureAddress = 0
		row.Publish = 0
		row.Immortal = 0
		// The kernel rejects an existing key. Never adopt or replace a row.
		if e := routeChange("CreateIpForwardEntry2", &row); e != nil {
			return e
		}
		s.routes = append(s.routes, row)
	}
	return s.checkRoutes(false)
}
func (s *Session) checkRoutes(remove bool) error {
	var err error
	for _, key := range s.routes {
		actual := key
		e := windows.GetIpForwardEntry2(&actual)
		if remove && (errors.Is(e, windows.ERROR_NOT_FOUND) || errors.Is(e, windows.ERROR_FILE_NOT_FOUND)) {
			continue
		}
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		if actual.InterfaceLuid != key.InterfaceLuid || actual.DestinationPrefix != key.DestinationPrefix || actual.NextHop != key.NextHop || actual.Protocol != key.Protocol || actual.Metric != key.Metric {
			err = errors.Join(err, errors.New("SGFG route identity changed; refusing to adopt/delete it"))
			continue
		}
		if remove {
			err = errors.Join(err, routeChange("DeleteIpForwardEntry2", &key))
		}
	}
	return err
}
