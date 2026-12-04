//go:build windows && amd64

package tunrun

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// An inheritable process attribute allowlist, not arbitrary inherited handles.
// The job is assigned IN CreateProcess, not after it: even if this helper is
// killed during launch, a live elevated backend cannot escape the kill job.
const attrJobList = 0x0002000d

const sgfgStopCode = 0x53474647

type child struct {
	pid      uint32
	path     string
	waitErr  error
	exitCode uint32
	job      windows.Handle
	exited   chan struct{}
	exitErr  error
}

func (c *child) stop() error {
	if c == nil {
		return nil
	}
	var e error
	if c.job != 0 {
		e = errors.Join(windows.TerminateJobObject(c.job, sgfgStopCode), windows.CloseHandle(c.job))
		c.job = 0
	}
	select {
	case <-c.exited:
		if c.waitErr != nil {
			return errors.Join(e, c.waitErr)
		}
		if c.exitCode != sgfgStopCode {
			return errors.Join(e, errors.New("backend exited independently of the authorized stop"))
		}
		return e
	case <-time.After(10 * time.Second):
		return errors.Join(e, errors.New("cannot confirm backend process exit"))
	}
}
func privateTemp(backend string) (string, error) {
	id, e := windows.GenerateGUID()
	if e != nil {
		return "", e
	}
	p := filepath.Join(filepath.Dir(filepath.Dir(backend)), "tun-runtime-"+id.String())
	name, e := windows.UTF16PtrFromString(p)
	if e != nil {
		return "", e
	}
	sd, e := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if e != nil {
		return "", e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if e := windows.CreateDirectory(name, &sa); e != nil {
		return "", e
	}
	return p, nil
}
func spawn(backend, tmp string, config []byte) (*child, error) {
	win, e := windows.GetSystemWindowsDirectory()
	if e != nil {
		return nil, e
	}
	sys, e := windows.GetSystemDirectory()
	if e != nil {
		return nil, e
	}
	exe, e := windows.UTF16PtrFromString(backend)
	if e != nil {
		return nil, e
	}
	// No config path from IPC. Source: v1.14.7 cmd/sing-box/cmd_run.go.
	cmd, e := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{backend, "run", "-c", "stdin"}))
	if e != nil {
		return nil, e
	}
	cwd, e := windows.UTF16PtrFromString(filepath.Dir(backend))
	if e != nil {
		return nil, e
	}
	var env []uint16
	for _, v := range []string{"PATH=" + sys, "SystemRoot=" + win, "TEMP=" + tmp, "TMP=" + tmp, "WINDIR=" + win} {
		s, e := windows.UTF16FromString(v)
		if e != nil {
			return nil, e
		}
		env = append(env, s...)
	}
	env = append(env, 0)
	j, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return nil, e
	}
	defer func() {
		if j != 0 {
			windows.CloseHandle(j)
		}
	}()
	limit := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limit.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e := windows.SetInformationJobObject(j, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limit)), uint32(unsafe.Sizeof(limit))); e != nil {
		return nil, e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	var in, writer windows.Handle
	if e := windows.CreatePipe(&in, &writer, &sa, 0); e != nil {
		return nil, e
	}
	defer windows.CloseHandle(in)
	ownedWriter := true
	defer func() {
		if ownedWriter {
			windows.CloseHandle(writer)
		}
	}()
	if e := windows.SetHandleInformation(writer, windows.HANDLE_FLAG_INHERIT, 0); e != nil {
		return nil, e
	}
	devNull, _ := windows.UTF16PtrFromString(`\\.\NUL`)
	// Drop backend logs, including malformed-policy errors. Never send backend
	// stderr or the authenticated SOCKS JSON into SGFG's UI/log artifacts.
	nul, e := windows.CreateFile(devNull, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, &sa, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		return nil, e
	}
	defer windows.CloseHandle(nul)
	attrs, e := windows.NewProcThreadAttributeList(3)
	if e != nil {
		return nil, e
	}
	defer attrs.Delete()
	hs := [2]windows.Handle{in, nul}
	if e := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&hs[0]), unsafe.Sizeof(hs)); e != nil {
		return nil, e
	}
	if e := attrs.Update(attrJobList, unsafe.Pointer(&j), unsafe.Sizeof(j)); e != nil {
		return nil, e
	}
	// Always prefer System32 images; prohibit remote/low-integrity image loads.
	// Never weaken machine policy if the host cannot support these mitigations.
	mitigation := uint64(1<<60 | 1<<56 | 1<<52)
	if e := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, unsafe.Pointer(&mitigation), unsafe.Sizeof(mitigation)); e != nil {
		return nil, e
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = in
	si.StdOutput = nul
	si.StdErr = nul
	var pi windows.ProcessInformation
	if e := windows.CreateProcess(exe, cmd, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW, &env[0], cwd, &si.StartupInfo, &pi); e != nil {
		return nil, e
	}
	windows.CloseHandle(pi.Thread)
	c := &child{job: j, exited: make(chan struct{}), pid: pi.ProcessId, path: backend}
	j = 0
	go func() {
		defer close(c.exited)
		defer windows.CloseHandle(pi.Process)
		state, e := windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		if e != nil || state != windows.WAIT_OBJECT_0 {
			c.exitErr = fmt.Errorf("backend wait failed (0x%x): %v", state, e)
			c.waitErr = c.exitErr
			return
		}
		var code uint32
		if e := windows.GetExitCodeProcess(pi.Process, &code); e != nil {
			c.exitErr = e
			c.waitErr = e
		} else {
			c.exitCode = code
			c.exitErr = fmt.Errorf("backend exited (status %d)", code)
		}
	}()
	// Make a private copy: a timed out pipe write must never race the caller
	// clearing its compiled JSON. Killing the job unblocks an unconsumed pipe.
	data := append([]byte(nil), config...)
	ownedWriter = false
	written := make(chan error, 1)
	go func() {
		defer clear(data)
		f := os.NewFile(uintptr(writer), "SGFG private backend input")
		n, e := f.Write(data)
		closeErr := f.Close()
		if e == nil && n != len(data) {
			e = errors.New("incomplete private configuration input")
		}
		written <- errors.Join(e, closeErr)
	}()
	select {
	case e := <-written:
		if e != nil {
			c.stop()
			return nil, e
		}
	case <-time.After(8 * time.Second):
		c.stop()
		return nil, errors.New("backend did not consume its private configuration")
	}
	return c, nil
}

// The direct exception is AppID + enabled Administrators, not a PID field.
// Reject even an already-running admin-owned instance using another config.
// Admin/SYSTEM able to subsequently alter WFP or create processes are trusted.
func soleBackend(path string, ours uint32) error {
	snap, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(snap)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	for e = windows.Process32First(snap, &p); e == nil; e = windows.Process32Next(snap, &p) {
		if p.ProcessID == ours || !strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), backendName) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.ProcessID)
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue
		}
		if err != nil {
			return errors.New("cannot verify another sing-box process")
		}
		var buf [32768]uint16
		n := uint32(len(buf))
		err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		windows.CloseHandle(h)
		if err != nil {
			return err
		}
		other := windows.UTF16ToString(buf[:n])
		if strings.EqualFold(path, other) {
			return errors.New("another process is using SGFG’s dedicated sing-box image")
		}
	}
	if !errors.Is(e, windows.ERROR_NO_MORE_FILES) {
		return e
	}
	return nil
}
