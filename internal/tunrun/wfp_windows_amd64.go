//go:build windows && amd64

package tunrun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Minimal 64-bit SDK ABI: fwpmu.h, fwpmtypes.h and fwptypes.h. All APIs are
// resolved from System32, with no shell, scripts, callouts or kernel drivers.
type guid = windows.GUID
type display struct{ name, description *uint16 }
type blob struct {
	size uint32
	data *byte
}
type fvalue struct {
	typ  uint32
	bits uintptr
}
type condition struct {
	key   guid
	match uint32
	value fvalue
}
type fwaction struct {
	typ uint32
	key guid
}
type fwfilter struct {
	key        guid
	label      display
	flags      uint32
	provider   *guid
	data       blob
	layer, sub guid
	weight     fvalue
	count      uint32
	conds      *condition
	action     fwaction
	_          [4]byte
	context    [16]byte
	reserved   *guid
	id         uint64
	effective  fvalue
}
type fwsession struct {
	key                 guid
	label               display
	flags, timeout, pid uint32
	sid                 *windows.SID
	user                *uint16
	kernel              int32
}
type fwprovider struct {
	key     guid
	label   display
	flags   uint32
	data    blob
	service *uint16
}
type fwsub struct {
	key      guid
	label    display
	flags    uint32
	provider *guid
	data     blob
	weight   uint16
}

var (
	providerMark = []byte("sgfg-ng:local-tun-guard:v1")
	_            [200 - unsafe.Sizeof(fwfilter{})]byte
	_            [unsafe.Sizeof(fwfilter{}) - 200]byte
	_            [40 - unsafe.Sizeof(condition{})]byte
	_            [unsafe.Sizeof(condition{}) - 40]byte
	registry     = windows.NewLazySystemDLL("fwpuclnt.dll")
	ownerKey     = mustGUID("e4ce98a5-c3b3-4e76-a38d-9a4a2fb27a20")
	subKey       = mustGUID("a13f2552-0641-4aa9-ad24-e207bac6cf20")
	layerKeys    = [6][2]guid{
		{mustGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82"), mustGUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")},
		{mustGUID("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), mustGUID("a3b42c97-9f04-4672-b87e-cee9c483257f")},
		{mustGUID("09e61aea-d214-46e2-9b21-b26b0b2f28c8"), mustGUID("e1735bde-013f-4655-b351-a49e15762df0")},
		{mustGUID("1e5c9fae-8a84-4135-a331-950b54229ecd"), mustGUID("a3b3ab6b-3564-488c-9117-f34e82142763")},
		{mustGUID("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4"), mustGUID("7b964818-19c7-493a-b71f-832c3684d28c")},
		{mustGUID("1247d66d-0b60-4a15-8d44-7155d0f53a0c"), mustGUID("55a650e1-5f0a-4eca-a653-88f53b26aa8c")},
	}
	fieldKeys = [...]guid{
		mustGUID("632ce23b-5167-435c-86d7-e903684aa80c"), mustGUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"),
		mustGUID("c35a604d-d22b-4e1a-91b4-68f674ee674b"), mustGUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045"),
		mustGUID("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957"), mustGUID("4cd62a49-59c3-4969-b7f3-bda5d32890a4"),
		mustGUID("93ae8f5b-7f6f-4719-98c8-14e97429ef04"), mustGUID("d78e1e87-8644-4ea5-9437-d809ecefc971"),
		mustGUID("af043a0a-b34d-4f86-979c-c90371af6e66"), mustGUID("667fd755-d695-434a-8af5-d3835a1259bc"),
	}
)

func mustGUID(s string) guid {
	g, e := windows.GUIDFromString("{" + s + "}")
	if e != nil {
		panic(e)
	}
	return g
}
func stableKey(i int) guid {
	g := mustGUID("3a5d3343-9970-4b3f-b03f-4f0780310000")
	g.Data4[7] = byte(i + 1)
	return g
}
func layers(f filter) guid {
	if f.is6 {
		return layerKeys[f.layer][1]
	}
	return layerKeys[f.layer][0]
}
func label(s string) display {
	n, err := windows.UTF16PtrFromString("SGFG TUN: " + s)
	if err != nil {
		panic(err)
	}
	return display{n, nil}
}

//go:uintptrescapes
func wfp(name string, args ...uintptr) error {
	p := registry.NewProc(name)
	if err := p.Find(); err != nil {
		return err
	}
	r, _, _ := p.Call(args...)
	if uint32(r) != 0 {
		return fmt.Errorf("%s (0x%08x): %w", name, uint32(r), syscall.Errno(uint32(r)))
	}
	return nil
}

type engine uintptr

func openEngine(dynamic bool) (engine, error) {
	s := fwsession{label: label("egress protection"), timeout: 5000}
	if dynamic {
		s.flags = 1
	}
	var h engine
	err := wfp("FwpmEngineOpen0", 0, 10, 0, uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(&h)))
	return h, err
}
func (h engine) close() error {
	if h == 0 {
		return nil
	}
	return wfp("FwpmEngineClose0", uintptr(h))
}
func (h engine) tx(fn func() error) error {
	if e := wfp("FwpmTransactionBegin0", uintptr(h), 0); e != nil {
		return e
	}
	committed := false
	defer func() {
		if !committed {
			_ = wfp("FwpmTransactionAbort0", uintptr(h))
		}
	}()
	if e := fn(); e != nil {
		return e
	}
	e := wfp("FwpmTransactionCommit0", uintptr(h))
	committed = e == nil
	return e
}

type condArena struct {
	p    runtime.Pinner
	apps []*blob
}

func (a *condArena) close() {
	for _, b := range a.apps {
		free(unsafe.Pointer(b))
	}
	a.p.Unpin()
}
func free(p unsafe.Pointer) {
	if p != nil {
		registry.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&p)))
	}
}
func pinned[T any](a *condArena, p *T) uintptr { a.p.Pin(p); return uintptr(unsafe.Pointer(p)) }
func (a *condArena) condition(t term) (condition, error) {
	c := condition{key: fieldKeys[t.field]}
	switch t.field {
	case flags:
		c.match = 6
		c.value = fvalue{3, uintptr(t.n)} // FWP_MATCH_FLAGS_ALL_SET, UINT32
	case ifIndex:
		c.value = fvalue{3, uintptr(t.n)}
	case protocol:
		c.value = fvalue{1, uintptr(t.n)}
	case remotePort:
		c.value = fvalue{2, uintptr(t.n)}
	case localInterface, nextInterface:
		v := new(uint64)
		*v = t.n
		c.value = fvalue{4, pinned(a, v)}
	case localIP, remoteIP:
		if t.ip.Is4() {
			v := t.ip.As4()
			c.value = fvalue{3, uintptr(binary.BigEndian.Uint32(v[:]))}
		} else {
			v := t.ip.As16()
			c.value = fvalue{11, pinned(a, &v)}
		}
	case appID:
		p, err := windows.UTF16PtrFromString(t.path)
		if err != nil {
			return c, err
		}
		var b *blob
		err = wfp("FwpmGetAppIdFromFileName0", uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&b)))
		if err != nil {
			return c, err
		}
		a.apps = append(a.apps, b)
		c.value = fvalue{12, uintptr(unsafe.Pointer(b))}
	case elevated:
		// FWP_ACTRL_MATCH_FILTER=1. A UAC-filtered admin token contains the
		// BA SID as deny-only, and cannot satisfy this positive allow ACE.
		sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:(A;;0x1;;;BA)")
		if err != nil {
			return c, err
		}
		a.p.Pin(sd)
		b := &blob{sd.Length(), (*byte)(unsafe.Pointer(sd))}
		c.value = fvalue{14, pinned(a, b)}
	default:
		return c, errors.New("unrecognized WFP condition")
	}
	return c, nil
}
func (h engine) add(f filter, key *guid) error {
	var a condArena
	defer a.close()
	cond := make([]condition, 0, len(f.terms))
	for _, t := range f.terms {
		c, e := a.condition(t)
		if e != nil {
			return e
		}
		cond = append(cond, c)
	}
	s := fwfilter{label: label(f.name), provider: &ownerKey, layer: layers(f), sub: subKey, weight: fvalue{1, uintptr(f.weight)}, count: uint32(len(cond)), action: fwaction{typ: 0x1001}}
	if key != nil {
		s.flags = 1
		s.key = *key
	} // PERSISTENT only on deny filters
	if f.permit {
		s.action.typ = 0x1002
	} // soft permit; NEVER CLEAR_ACTION_RIGHT
	if len(cond) > 0 {
		s.conds = &cond[0]
	}
	sd, e := objectSD()
	if e != nil {
		return e
	}
	var id uint64
	return wfp("FwpmFilterAdd0", uintptr(h), uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(sd)), uintptr(unsafe.Pointer(&id)))
}
func installGuard() (engine, error) {
	h, e := openEngine(false)
	if e != nil {
		return 0, e
	}
	e = h.tx(func() error {
		if e := h.checkPriority(); e != nil {
			return e
		}
		sd, e := objectSD()
		if e != nil {
			return e
		}
		p := fwprovider{key: ownerKey, label: label("leak prevention"), flags: 1, data: blob{uint32(len(providerMark)), &providerMark[0]}}
		if e := wfp("FwpmProviderAdd0", uintptr(h), uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(sd))); e != nil {
			return fmt.Errorf("cannot claim SGFG WFP provider (if quarantine remains, use explicit recovery): %w", e)
		}
		s := fwsub{key: subKey, label: label("independent quarantine"), provider: &ownerKey, flags: 1, weight: 0xffff}
		if e := wfp("FwpmSubLayerAdd0", uintptr(h), uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(sd))); e != nil {
			return e
		}
		for i, f := range quarantine() {
			k := stableKey(i)
			if e := h.add(f, &k); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		h.close()
		return 0, e
	}
	return h, nil
}

// Recovery checks the object's identity as well as its fixed key. A foreign
// dependency causes the transaction (including any individual deletes) to
// roll back. No wildcard removal of a Windows or third-party rule.
func (h engine) removeGuard() error {
	return h.tx(func() error {
		for i, f := range quarantine() {
			k := stableKey(i)
			var found *fwfilter
			e := wfp("FwpmFilterGetByKey0", uintptr(h), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&found)))
			if errors.Is(e, syscall.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
				continue
			}
			if e != nil {
				return e
			}
			ok := found != nil && found.key == k && found.provider != nil && *found.provider == ownerKey && found.sub == subKey && found.layer == layers(f) && found.action.typ == 0x1001 && found.flags&1 != 0
			free(unsafe.Pointer(found))
			if !ok {
				return errors.New("SGFG filter identity mismatch; recovery refused")
			}
			if e = wfp("FwpmFilterDeleteByKey0", uintptr(h), uintptr(unsafe.Pointer(&k))); e != nil {
				return e
			}
		}
		var s *fwsub
		e := wfp("FwpmSubLayerGetByKey0", uintptr(h), uintptr(unsafe.Pointer(&subKey)), uintptr(unsafe.Pointer(&s)))
		if e == nil {
			ok := s != nil && s.provider != nil && *s.provider == ownerKey && s.key == subKey
			free(unsafe.Pointer(s))
			if !ok {
				return errors.New("SGFG sublayer identity mismatch")
			}
			e = wfp("FwpmSubLayerDeleteByKey0", uintptr(h), uintptr(unsafe.Pointer(&subKey)))
		}
		if e != nil && !errors.Is(e, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
			return e
		}
		var provider *fwprovider
		e = wfp("FwpmProviderGetByKey0", uintptr(h), uintptr(unsafe.Pointer(&ownerKey)), uintptr(unsafe.Pointer(&provider)))
		if errors.Is(e, syscall.Errno(windows.FWP_E_PROVIDER_NOT_FOUND)) {
			return nil
		}
		if e != nil {
			return e
		}
		ok := provider != nil && provider.data.size == uint32(len(providerMark)) && provider.data.data != nil && string(unsafe.Slice(provider.data.data, int(provider.data.size))) == string(providerMark) && provider.key == ownerKey && provider.flags&1 != 0 && provider.label.name != nil && windows.UTF16PtrToString(provider.label.name) == "SGFG TUN: leak prevention"
		free(unsafe.Pointer(provider))
		if !ok {
			return errors.New("SGFG provider identity mismatch; recovery refused")
		}
		var owner *windows.SID
		var sd *windows.SECURITY_DESCRIPTOR
		e = wfp("FwpmProviderGetSecurityInfoByKey0", uintptr(h), uintptr(unsafe.Pointer(&ownerKey)), uintptr(windows.OWNER_SECURITY_INFORMATION), uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
		if e != nil {
			return e
		}
		owned := adminOwner(owner)
		free(unsafe.Pointer(sd))
		if !owned {
			return errors.New("unexpected SGFG WFP security owner")
		}
		e = wfp("FwpmProviderDeleteByKey0", uintptr(h), uintptr(unsafe.Pointer(&ownerKey)))
		if errors.Is(e, syscall.Errno(windows.FWP_E_PROVIDER_NOT_FOUND)) {
			return nil
		}
		return e
	})
}

// Unknown ordering for equal-weight sublayers could permit traffic before our
// default deny. Leave existing security software untouched and refuse to arm.
func (h engine) checkPriority() error {
	var cursor uintptr
	if err := wfp("FwpmSubLayerCreateEnumHandle0", uintptr(h), 0, uintptr(unsafe.Pointer(&cursor))); err != nil {
		return err
	}
	defer wfp("FwpmSubLayerDestroyEnumHandle0", uintptr(h), cursor)
	for {
		var rows **fwsub
		var n uint32
		if err := wfp("FwpmSubLayerEnum0", uintptr(h), cursor, 128, uintptr(unsafe.Pointer(&rows)), uintptr(unsafe.Pointer(&n))); err != nil {
			return err
		}
		conflict := false
		if n > 128 || (n != 0 && rows == nil) {
			free(unsafe.Pointer(rows))
			return errors.New("malformed WFP sublayer enumeration")
		}
		for _, s := range unsafe.Slice(rows, int(n)) {
			if s == nil || (s.weight == 0xffff && s.key != subKey) {
				conflict = true
				break
			}
		}
		free(unsafe.Pointer(rows))
		if conflict {
			return errors.New("another highest-priority WFP sublayer exists; SGFG refuses to compete with it")
		}
		if n < 128 {
			return nil
		}
	}
}
func objectSD() (*windows.SECURITY_DESCRIPTOR, error) {
	// Administrators and SYSTEM own enforcement. Other users can inspect but
	// cannot alter it, including the initiating user's unelevated token.
	return windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;WD)")
}
