//go:build windows && amd64

package tunrun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"sgfg-ng/internal/tunpolicy"
)

type Session struct {
	stateMu  sync.Mutex
	stopping chan struct{}
	routes   []windows.MibIpForwardRow2

	once            sync.Once
	done            chan struct{}
	held            *lockedFiles
	persist, active engine
	lock            windows.Handle
	backend         *child
	tmp             string
	tun             uint64
	err             error // published through done
}

func assertHelper() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("TUN requires the elevated SGFG helper")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if !strings.EqualFold(filepath.Base(exe), "sgfg-driver-helper.exe") {
		return errors.New("TUN operations require the packaged SGFG helper")
	}
	return VerifyAppImage(exe)
}

// Security on this machine-wide name only grants admins access. A pre-created
// object, collision or concurrent helper is an availability failure, never
// permission to reuse it or to recover while a live session is arming.
func claim() (windows.Handle, error) {
	sd, e := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if e != nil {
		return 0, e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	n, _ := windows.UTF16PtrFromString(`Global\SGFG.TUN.65bfb83e-18b5-4538-a25b-0cb89585d8e9`)
	h, e := windows.CreateMutex(&sa, false, n)
	if e != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return 0, fmt.Errorf("TUN active, arming or recovery already in progress: %w", e)
	}
	return h, nil
}
func Run(p tunpolicy.Profile, port int, secret, endpoint, parentExe string) (*Session, error) {
	if !tunpolicy.LabEnabled {
		return nil, errors.New("TUN live enforcement disabled; isolated Windows acceptance build required")
	}
	if e := assertHelper(); e != nil {
		return nil, e
	}
	if !strings.EqualFold(filepath.Base(parentExe), "sgfg-ng.exe") {
		return nil, errors.New("unexpected TUN parent image")
	}
	if e := VerifyAppImage(parentExe); e != nil {
		return nil, e
	}
	cfg, e := tunpolicy.Compile(p, port, secret, endpoint)
	if e != nil {
		return nil, e
	}
	defer clear(cfg)
	ep, e := netip.ParseAddrPort(endpoint)
	if e != nil {
		return nil, e
	}
	if !ep.Addr().IsGlobalUnicast() || ep.Addr().Is4In6() || ep.Addr().Zone() != "" || ep.Port() == 0 {
		return nil, errors.New("TUN uplink must be a scoped-free unicast literal and nonzero UDP port")
	}
	lock, e := claim()
	if e != nil {
		return nil, e
	}
	s := &Session{lock: lock, done: make(chan struct{}), stopping: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			s.cleanup(false)
		}
	}()
	if _, found, e := lookupTun(); e != nil {
		return nil, e
	} else if found {
		return nil, errors.New("refusing to reuse a pre-existing SGFG-TUN adapter")
	}
	wan, e := physical(ep.Addr())
	if e != nil {
		return nil, e
	}
	hasFamily := false
	for _, ip := range wan.ips {
		if ip.Is6() == ep.Addr().Is6() {
			hasFamily = true
		}
	}
	if !hasFamily {
		return nil, errors.New("no eligible source on original hardware uplink")
	}
	files, path, e := openBackend()
	if e != nil {
		return nil, e
	}
	s.held = files
	if e = soleBackend(path, 0); e != nil {
		return nil, e
	}
	cfgBound, e := bindCompiled(cfg, wan.alias, p.HasDirect())
	if e != nil {
		return nil, e
	}
	defer clear(cfgBound)
	s.tmp, e = privateTemp(path)
	if e != nil {
		return nil, e
	}
	// Nothing has created an adapter, changed a route, or promised connectivity
	// before this commit. After it NO startup failure removes quarantine.
	s.persist, e = installGuard()
	if e != nil {
		return nil, e
	}
	fail := func(e error) (*Session, error) {
		return nil, fmt.Errorf("SGFG quarantine retained; use explicit recovery after inspection: %w", e)
	}
	s.backend, e = spawn(path, s.tmp, cfgBound)
	if e != nil {
		return fail(e)
	}
	expire := time.NewTimer(20 * time.Second)
	defer expire.Stop()
	tick := time.NewTicker(120 * time.Millisecond)
	defer tick.Stop()
	var tun adapter
wait:
	for {
		select {
		case <-s.backend.exited:
			return fail(s.backend.exitErr)
		case <-expire.C:
			return fail(errors.New("timed out validating SGFG-TUN"))
		case <-tick.C:
			var ready bool
			tun, ready, e = readyTun()
			if e != nil {
				return fail(e)
			}
			if ready {
				break wait
			}
		}
	}
	if e = soleBackend(path, s.backend.pid); e != nil {
		return fail(e)
	}
	if e = s.addRoutes(tun); e != nil {
		return fail(e)
	}
	filters, e := activePlan(ep, parentExe, path, p.HasDirect(), wan, tun)
	if e != nil {
		return fail(e)
	}
	s.active, e = openEngine(true)
	if e != nil {
		return fail(e)
	}
	e = s.active.tx(func() error {
		if e := s.active.checkPriority(); e != nil {
			return e
		}
		for _, f := range filters {
			if e := s.active.add(f, nil); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return fail(e)
	}
	select {
	case <-s.backend.exited:
		return fail(s.backend.exitErr)
	default:
	}
	s.tun = tun.luid
	ok = true
	go s.monitor()
	return s, nil
}

// Exceptions disappear first. Do not withdraw quarantine on an error, on an
// observed child exit, while its adapter still exists, or after a pipe loss.
func (s *Session) cleanup(normal bool) error {
	var e error
	if s.active != 0 {
		e = errors.Join(e, s.active.close())
	}
	if len(s.routes) > 0 {
		e = errors.Join(e, s.checkRoutes(true))
	}
	if s.backend != nil {
		e = errors.Join(e, s.backend.stop())
	}
	if normal && e == nil && s.persist != 0 {
		limit := time.Now().Add(5 * time.Second)
		for {
			_, found, le := lookupTun()
			if le != nil {
				e = le
				break
			}
			if !found {
				break
			}
			if time.Now().After(limit) {
				e = errors.New("SGFG adapter still present; inspect it before recovery")
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if e == nil {
			e = s.persist.removeGuard()
		}
	}
	if s.persist != 0 {
		e = errors.Join(e, s.persist.close())
	}
	if s.held != nil {
		s.held.close()
	}
	// Never recursively delete a privileged path. If an interrupted driver
	// installation left files, leave this private directory for inspection.
	if s.tmp != "" {
		if te := os.Remove(s.tmp); te != nil && !errors.Is(te, windows.ERROR_DIR_NOT_EMPTY) && !errors.Is(te, os.ErrNotExist) {
			e = errors.Join(e, te)
		}
	}
	if s.lock != 0 {
		e = errors.Join(e, windows.CloseHandle(s.lock))
	}
	return e
}
func (s *Session) finish(normal bool, cause error) error {
	s.once.Do(func() {
		close(s.stopping)
		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		if normal {
			select {
			case <-s.backend.exited:
				normal = false
				cause = s.backend.exitErr
			default:
			}
		}
		e := s.cleanup(normal)
		if !normal || e != nil {
			s.err = errors.Join(errors.New("TUN stopped; inspect SGFG quarantine and use explicit recovery"), cause, e)
		}
		close(s.done)
	})
	<-s.done
	return s.err
}
func (s *Session) monitor() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-s.backend.exited:
			s.finish(false, s.backend.exitErr)
			return
		case <-s.stopping:
			return
		case <-t.C:
			if e := s.inspect(); e != nil {
				s.finish(false, e)
				return
			}
		}
	}
}
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Close is reserved for an explicit, authenticated user disconnect.
func (s *Session) Close() error { return s.finish(true, nil) }

// Abort is used for control/parent loss; it must NEVER release quarantine.
func (s *Session) Abort() error { return s.finish(false, nil) }
func Recover() error {
	if e := assertHelper(); e != nil {
		return e
	}
	lock, e := claim()
	if e != nil {
		return e
	}
	defer windows.CloseHandle(lock)
	if _, found, e := lookupTun(); e != nil {
		return e
	} else if found {
		return errors.New("SGFG-TUN still exists; stop its owning backend and inspect the adapter before recovery")
	}
	h, e := openEngine(false)
	if e != nil {
		return e
	}
	defer h.close()
	return h.removeGuard()
}

func (s *Session) inspect() error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	select {
	case <-s.stopping:
		return nil
	default:
	}
	t, ready, e := readyTun()
	if e != nil || !ready || t.luid != s.tun {
		return errors.Join(errors.New("TUN adapter changed"), e)
	}
	if e = soleBackend(s.backend.path, s.backend.pid); e != nil {
		return e
	}
	if e = s.checkRoutes(false); e != nil {
		return e
	}
	return s.active.checkPriority()
}
