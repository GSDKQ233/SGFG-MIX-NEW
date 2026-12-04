"""Client for the local SGFG WFP service; the service never executes client code."""
import ctypes
from ctypes import wintypes as w
from contextlib import contextmanager
import os
from pathlib import Path
import time

SERVICE = "SGFGGuard"
PIPE = r"\\.\pipe\SGFG.Desktop.Guard.v1"
K = ctypes.WinDLL("kernel32", use_last_error=True)
A = ctypes.WinDLL("advapi32", use_last_error=True)

def api(lib, name, result, *args):
    call = getattr(lib, name)
    call.restype, call.argtypes = result, list(args)
    return call

def folder(csidl):
    buf = ctypes.create_unicode_buffer(32768)
    get = api(ctypes.windll.shell32, "SHGetFolderPathW", ctypes.c_long,
              w.HWND, ctypes.c_int, w.HANDLE, w.DWORD, w.LPWSTR)
    if get(None, csidl, None, 0, buf):
        raise RuntimeError("Cannot locate Windows application directory.")
    return Path(buf.value)

def system32():
    buf = ctypes.create_unicode_buffer(32768)
    n = api(K, "GetSystemDirectoryW", w.UINT, w.LPWSTR, w.UINT)(buf, len(buf))
    if not 0 < n < len(buf):
        raise ctypes.WinError(ctypes.get_last_error())
    return Path(buf.value)

PROGRAMS = folder(0x26)
APPDATA_LOCAL = folder(0x1c)
SHARED = folder(0x23) / "SGFGDesktop"
INSTALLED = PROGRAMS / "SGFG" / "Desktop"
close = api(K, "CloseHandle", w.BOOL, w.HANDLE)
close_scm = api(A, "CloseServiceHandle", w.BOOL, w.HANDLE)
open_scm = api(A, "OpenSCManagerW", w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD)
open_service = api(A, "OpenServiceW", w.HANDLE, w.HANDLE, w.LPCWSTR, w.DWORD)
query_service = api(A, "QueryServiceStatusEx", w.BOOL, w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD))
open_file = api(K, "CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
peer_pid = api(K, "GetNamedPipeServerProcessId", w.BOOL, w.HANDLE, ctypes.POINTER(w.ULONG))
wait_pipe = api(K, "WaitNamedPipeW", w.BOOL, w.LPCWSTR, w.DWORD)

def service_pid():
    manager = open_scm(None, None, 1)
    if not manager:
        return 0
    try:
        service = open_service(manager, SERVICE, 4)
        if not service:
            return 0
        try:
            values, needed = (w.DWORD * 9)(), w.DWORD()
            if query_service(service, 0, ctypes.byref(values), ctypes.sizeof(values), ctypes.byref(needed)) and values[1] == 4:
                return int(values[7])
            return 0
        finally:
            close_scm(service)
    finally:
        close_scm(manager)

class Channel:
    def __init__(self):
        import msvcrt
        pid = service_pid()
        if not pid:
            raise RuntimeError("SGFG Guard service is unavailable. Install or start SGFGGuard.")
        if not wait_pipe(PIPE, 3000):
            raise RuntimeError("SGFG Guard control channel is unavailable.")
        # Minimal pipe data rights, never FILE_CREATE_PIPE_INSTANCE. Local impersonation
        # lets the service check the caller's elevated token after reading the request.
        handle = open_file(PIPE, 0x100003, 0, None, 3, 0x00120000, None)
        if handle in (None, w.HANDLE(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            actual = w.ULONG()
            if not peer_pid(handle, ctypes.byref(actual)) or actual.value != pid:
                raise RuntimeError("Unexpected SGFG Guard pipe owner.")
            fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        except BaseException:
            close(handle)
            raise
        self.handle = handle
        self.stream = os.fdopen(fd, "r+b", buffering=0)

    def request(self, command):
        self.stream.write(command.encode("ascii") + b"\n")
        deadline = time.monotonic() + (7 if command in ("PING","STATUS") else 30)
        data = bytearray()
        peek = api(K,"PeekNamedPipe",w.BOOL,w.HANDLE,w.LPVOID,w.DWORD,w.LPVOID,ctypes.POINTER(w.DWORD),w.LPVOID)
        while not data.endswith(b"\n") and len(data) < 242:
            available = w.DWORD()
            if not peek(self.handle,None,0,None,ctypes.byref(available),None):
                raise RuntimeError("SGFG Guard connection closed.")
            if available.value:
                data.extend(self.stream.read(min(242-len(data),available.value)))
            elif time.monotonic() >= deadline:
                raise RuntimeError("SGFG Guard response timed out.")
            else:
                time.sleep(.025)
        if not data.endswith(b"\n") or not data.startswith(b"OK "):
            raise RuntimeError(data.decode("ascii","replace").strip() or "SGFG Guard connection lost.")
        return data[3:-1].decode("ascii")

    def close(self):
        self.stream.close()

def status():
    if not service_pid():
        return "OFFLINE"
    try:
        ch = Channel()
        try:
            return ch.request("STATUS")
        finally:
            ch.close()
    except (OSError, RuntimeError):
        return "UNAVAILABLE"

@contextmanager
def filtered_user_for_status():
    """Mirror the pre-existing per-user status only with a non-elevated token."""
    token, linked = w.HANDLE(), w.HANDLE()
    current = api(K,"GetCurrentProcess",w.HANDLE)()
    open_token = api(A,"OpenProcessToken",w.BOOL,w.HANDLE,w.DWORD,ctypes.POINTER(w.HANDLE))
    query = api(A,"GetTokenInformation",w.BOOL,w.HANDLE,ctypes.c_int,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD))
    impersonate = api(A,"ImpersonateLoggedOnUser",w.BOOL,w.HANDLE)
    revert = api(A,"RevertToSelf",w.BOOL)
    size = w.DWORD()
    did = False
    try:
        if open_token(current,8,ctypes.byref(token)) and query(token,19,ctypes.byref(linked),ctypes.sizeof(linked),ctypes.byref(size)):
            elevated = w.DWORD(1)
            if query(linked,20,ctypes.byref(elevated),ctypes.sizeof(elevated),ctypes.byref(size)) and not elevated.value:
                did = bool(impersonate(linked))
        yield did
    finally:
        if did and not revert():
            os._exit(71)
        if linked: close(linked)
        if token: close(token)
