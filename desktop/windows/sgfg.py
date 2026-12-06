"""Run sing-box routing and an independent OMHY v1.4.0 client on Windows."""

import argparse
import collections
import ctypes
from ctypes import wintypes as wt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess as sp
import sys
import threading
import time
import uuid
import _winapi as win
import winreg
import guard_client as guard
import management as mg


ROOT = Path(__file__).resolve().parent
PRIVATE = guard.APPDATA_LOCAL / "SGFG" / "sing-box-omhy-1.4"
SING = guard.PROGRAMS / "SGFG" / "sing-box-1.14.7" / "sing-box.exe"
OMHY = (ROOT if ROOT == guard.INSTALLED else PRIVATE) / "oh-my-hysteria-windows-amd64.exe"
OMHY_SHA = "b937e28bcdae7294e5bcb75fdc4fd165bb8c570dc806c4dee02bbdd97849f886"
STATE = PRIVATE / "status.json"
FRONT, BACK, WIRE = 17888, 17889, 17890
EVENT = "Local\\SGFG-SingBox-" + hashlib.sha256(str(PRIVATE).casefold().encode()).hexdigest()[:24]
K = ctypes.WinDLL("kernel32", use_last_error=True)
K.CreateEventW.argtypes = [wt.LPVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
K.CreateEventW.restype = wt.HANDLE
K.OpenEventW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
K.OpenEventW.restype = wt.HANDLE
K.GetNamedPipeClientProcessId.argtypes = [wt.HANDLE, ctypes.POINTER(wt.ULONG)]
K.SetEvent.argtypes = [wt.HANDLE]
K.CloseHandle.argtypes = [wt.HANDLE]
K.LocalFree.argtypes = [wt.HANDLE]
K.LocalFree.restype = wt.HANDLE


class Blob(ctypes.Structure):
    _fields_ = [("size", wt.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(data, encrypt=False):
    backing = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source, target = Blob(len(data), backing), Blob()
    api = ctypes.WinDLL("crypt32", use_last_error=True)
    operation = api.CryptProtectData if encrypt else api.CryptUnprotectData
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        K.LocalFree(target.data)


def policy_dir(tun):
    if tun or ROOT != guard.INSTALLED or ctypes.windll.shell32.IsUserAnAdmin():
        return ROOT
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\SGFGDesktop") as key:
            candidate = Path(winreg.QueryValueEx(key,"ProfileDirectory")[0])
            if candidate.is_absolute() and (candidate / "sing-box.json").is_file():
                return candidate
    except (OSError, TypeError, ValueError):
        pass
    return ROOT


def windows_network():
    script = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$physical=@(Get-NetAdapter -Physical | Where-Object Status -eq Up)
$routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0')
$r=$routes | Where-Object { $_.InterfaceIndex -in $physical.ifIndex } |
    Sort-Object @{Expression={$_.RouteMetric+$_.InterfaceMetric}} | Select-Object -First 1
if(-not $r){throw 'No physical IPv4 default route'}
$dns=@((Get-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).ServerAddresses |
    Where-Object {$_ -notmatch '^(0\.|127\.|198\.(18|19)\.)'})
if(-not $dns.Count){throw 'No physical IPv4 DNS resolver'}
$vpn=@(Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and
    ($_.Name -match 'Mihomo|Clash' -or $_.InterfaceDescription -match 'Mihomo|Clash|Meta Tunnel')})
$scope=@('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')
$capture=@(Get-NetRoute | Where-Object { $_.InterfaceIndex -in $vpn.ifIndex -and $_.DestinationPrefix -in $scope })
@{name=$r.InterfaceAlias;index=[int]$r.InterfaceIndex;dns=$dns[0];clashTun=($capture.Count -gt 0)} | ConvertTo-Json -Compress
"""
    shell = guard.system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    env = dict(os.environ)
    if ctypes.windll.shell32.IsUserAnAdmin():
        env["PSModulePath"] = str(shell.parent / "Modules") + os.pathsep + str(guard.PROGRAMS / "WindowsPowerShell" / "Modules")
        env["PATH"] = os.pathsep.join(map(str,(guard.system32(),shell.parent)))
    proc = sp.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                  env=env, capture_output=True, creationflags=sp.CREATE_NO_WINDOW, timeout=35)
    if proc.returncode:
        raise RuntimeError("Could not find the physical default interface and DNS resolver.")
    return json.loads(proc.stdout.decode("utf-8-sig"))


def read_node(label):
    nodes, _ = mg.nodes(sys.modules[__name__])
    selected = label or nodes["default"]
    if not selected:
        raise ValueError("请先添加并选择桌面节点。")
    mg.node_id(selected)
    if selected not in nodes["nodes"]:
        raise ValueError("所选桌面节点不存在。")
    return selected, nodes["nodes"][selected]


def required_tag(items, tag):
    """Return a reserved profile role, never an array position or an ambiguous match."""
    matches = ([item for item in items if isinstance(item, dict) and item.get("tag") == tag]
               if isinstance(items, list) else [])
    if len(matches) != 1:
        raise ValueError(f"配置中必须有且只有一个 {tag} 标签。")
    return matches[0]


def _tun_tags(items):
    if not isinstance(items, list):
        raise ValueError("受保护 TUN 需要具名的 DNS 服务器和出口。")
    tags = {}
    for item in items:
        tag = item.get("tag") if isinstance(item, dict) else None
        if not isinstance(tag, str) or not tag or tag in tags:
            raise ValueError("受保护 TUN 的 DNS 或出口标签缺失或重复。")
        tags[tag] = item
    return tags


def _other_tag(value, allowed):
    return value not in (None, "") and (not isinstance(value, str) or value not in allowed)


def _tun_resolver(options, key, target, protected):
    # sing-box accepts a tag or an object. Keep e.g. the address family and cache options.
    old = options.get(key)
    tag = old.get("server") if isinstance(old, dict) else old
    if _other_tag(tag, protected | {"bootstrap"}):
        raise ValueError("受保护 TUN 的域名解析器不受支持；请检查 sing-box.json。")
    if target != "bootstrap" and tag in protected:
        return  # Keep an explicitly selected, independently protected resolver.
    if isinstance(old, dict):
        old["server"] = target
    else:
        options[key] = target


def _protect_tun_dns(config, network):
    """Separate user lookups from the physical lookup needed to bring OMHY up."""
    dns, route = config["dns"], config["route"]
    servers, out = _tun_tags(dns.get("servers")), _tun_tags(config.get("outbounds"))
    bridge, wire, bootstrap = out.get("omhy", {}), out.get("node-physical", {}), servers.get("bootstrap", {})
    if (bridge.get("type") != "socks" or bridge.get("server") != "127.0.0.1" or
            bridge.get("server_port") != BACK or bridge.get("version", "5") not in ("", "5") or bridge.get("detour")):
        raise ValueError("受保护 TUN 的 omhy 必须连接到本机的 SOCKS5 桥。")
    if (wire.get("type") != "direct" or wire.get("detour") or bootstrap.get("type") != "udp"
            or bootstrap.get("detour") or bootstrap.get("domain_resolver") not in (None, "")):
        raise ValueError("受保护 TUN 缺少独立的 node-physical / bootstrap 节点引导通道。")
    if not isinstance(network.get("name"), str) or not network["name"].strip():
        raise ValueError("受保护 TUN 需要可绑定的物理网络接口。")
    try:
        ipaddress.IPv4Address(str(network.get("dns")))
    except ValueError:
        raise ValueError("受保护 TUN 需要物理接口的 IPv4 DNS 地址。") from None

    # In 1.14.7, DoH with a SOCKS5 detour and no domain_resolver sends even a DoH
    # hostname to the remote peer. An explicit local lookup could recurse or go clear.
    protected = {tag for tag, server in servers.items()
                 if server.get("type") == "https" and server.get("detour") == "omhy"
                 and isinstance(server.get("server"), str) and server["server"].strip()
                 and server.get("domain_resolver") in (None, "") and isinstance(server.get("tls", {}), dict)
                 and not server.get("tls", {}).get("insecure")}
    final = dns.get("final")
    if not isinstance(final, str) or final not in protected:
        raise ValueError("受保护 TUN 的 dns.final 必须选择经 omhy 的可信 HTTPS DNS，不能使用物理 DNS 或循环解析。")
    ordinary = {tag for tag, item in out.items() if item.get("type") == "direct" and tag != "node-physical"}
    ordinary.add("omhy")
    if not isinstance(route.get("final"), str) or route["final"] not in ordinary:
        raise ValueError("受保护 TUN 的默认出口不能使用节点引导通道或未知出口。")
    # Validate the editable rules *before* adding our sole node-wire -> node-physical rule.
    for rule in route["rules"]:
        if (not isinstance(rule, dict) or rule.get("action") == "bypass" or _other_tag(rule.get("outbound"), ordinary)
                or (rule.get("action") == "resolve" and _other_tag(rule.get("server"), protected))):
            raise ValueError("受保护 TUN 的分流规则不能绕过受保护 DNS 或使用节点引导出口。")
    dns_rules = dns.get("rules", [])
    if not isinstance(dns_rules, list) or any(
            not isinstance(rule, dict) or _other_tag(rule.get("server"), protected) for rule in dns_rules):
        raise ValueError("受保护 TUN 的 DNS 规则不能将用户查询发往物理或未受保护的解析器。")

    # dns.final alone does NOT govern a direct outbound's explicit domain_resolver.
    _tun_resolver(route, "default_domain_resolver", final, protected)
    for tag in ordinary - {"omhy"}:
        # An unspecified resolver inherits the full route-level options, not just its tag.
        if out[tag].get("domain_resolver") not in (None, ""):
            _tun_resolver(out[tag], "domain_resolver", final, protected)
    _tun_resolver(wire, "domain_resolver", "bootstrap", protected)


def make_configs(node, network, tun, bridge_key, metadata=None):
    directory = policy_dir(tun)
    config = json.loads((directory / "sing-box.json").read_text(encoding="utf-8-sig"))
    version = mg.profile(sys.modules[__name__], tun).apply(config)
    config["log"].update(level="debug", disabled=False)
    if metadata is not None:
        metadata["policyVersion"] = version
    config["inbounds"].append({"type": "direct", "tag": "node-wire", "network": "udp",
                               "listen": "127.0.0.1", "listen_port": WIRE})
    if tun:
        overlay = json.loads((ROOT / "tun.json").read_text(encoding="utf-8-sig"))
        config["inbounds"].append(overlay["inbound"])
        config["route"]["rules"][:0] = overlay["rules"]
        _protect_tun_dns(config, network)
    bridge = required_tag(config.get("outbounds"), "omhy")
    bridge.update(username="sgfg", password=bridge_key)
    for item in config["outbounds"]:
        if item["type"] == "direct":
            item["bind_interface"] = network["name"]
    dns = config.get("dns")
    bootstrap = required_tag(dns.get("servers") if isinstance(dns, dict) else None, "bootstrap")
    bootstrap.update(server=network["dns"], bind_interface=network["name"])
    config["route"]["rules"].insert(0, {
        "inbound": ["node-wire"], "action": "route", "outbound": "node-physical",
        "override_address": node["server"], "override_port": node["port"], "udp_connect": True,
    })
    transport = {
        "server": f"127.0.0.1:{WIRE}", "auth": node["auth"], "lazy": False,
        "tls": {"sni": node["sni"], "insecure": False},
        "obfs": {"type": "mariner", "mariner": {"password": node["transportPassword"]}},
        "congestion": {"type": "bbr"},
        "socks5": {"listen": f"127.0.0.1:{BACK}", "username": "sgfg", "password": bridge_key},
    }
    return json.dumps(config).encode(), json.dumps(transport).encode()


def check_config(config):
    proc = sp.run([str(SING), "check", "-c", "stdin"], input=config, cwd=ROOT, capture_output=True,
                  creationflags=sp.CREATE_NO_WINDOW, timeout=30)
    if proc.returncode:
        # Configuration failures refer to fields or rule sets. Suppress private endpoint values.
        text = proc.stderr.decode("utf-8", "replace")
        field = re.search(r"(?:unknown field|unknown outbound type|unsupported rule-set version)[^\r\n]{0,85}", text)
        detail = field[0] if field else "see the editable sing-box configuration"
        raise RuntimeError("sing-box check failed: " + detail)


def send_config_pipe(pipe, proc, body):
    wait = win.ConnectNamedPipe(pipe, overlapped=True)
    try:
        end = time.monotonic() + 12
        while win.WaitForSingleObject(wait.event, 100) != 0:
            if proc.poll() is not None or time.monotonic() >= end:
                raise RuntimeError("OMHY did not open its configuration pipe.")
        wait.GetOverlappedResult(True)
        client = wt.ULONG()
        if not K.GetNamedPipeClientProcessId(pipe, ctypes.byref(client)) or client.value != proc.pid:
            raise RuntimeError("Unexpected configuration pipe client.")
        write, _ = win.WriteFile(pipe, body, overlapped=True)
        if win.WaitForSingleObject(write.event, 5000) != 0:
            write.cancel()
            raise RuntimeError("OMHY configuration pipe timed out.")
        written, error = write.GetOverlappedResult(True)
        if error or written != len(body):
            raise RuntimeError("OMHY configuration was incomplete.")
        # Wait for the small local read to complete before signalling EOF.
        if not K.FlushFileBuffers(wt.HANDLE(pipe)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        win.CloseHandle(pipe)


class JobLimits(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong),
                ("flags", wt.DWORD), ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t),
                ("active", wt.DWORD), ("affinity", ctypes.c_size_t), ("priority", wt.DWORD),
                ("scheduling", wt.DWORD)]


class JobInfo(ctypes.Structure):
    _fields_ = [("basic", JobLimits), ("io", ctypes.c_ulonglong * 6),
                ("memory_limits_and_peaks", ctypes.c_size_t * 4)]


def child_job():
    K.CreateJobObjectW.argtypes = [wt.LPVOID, wt.LPCWSTR]
    K.CreateJobObjectW.restype = wt.HANDLE
    K.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
    K.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    info = JobInfo()
    info.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    handle = K.CreateJobObjectW(None, None)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    if not K.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
        err = ctypes.get_last_error()
        K.CloseHandle(handle)
        raise ctypes.WinError(err)
    return handle


def stop_child(child):
    if child.poll() is None:
        try:
            child.send_signal(signal.CTRL_BREAK_EVENT)
            child.wait(timeout=5)
        except (OSError, sp.TimeoutExpired):
            if child.poll() is None:
                child.terminate()
    child.wait(timeout=5)


def read_state(tun=False):
    path = guard.SHARED / "tun-status.json" if tun and ROOT == guard.INSTALLED else STATE
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}


def write_state(path, state):
    pending = path.with_name("status-" + str(os.getpid()) + ".tmp")
    pending.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    os.replace(pending, path)


def save_state(state):
    if ctypes.windll.shell32.IsUserAnAdmin() and ROOT == guard.INSTALLED:
        if state.get("mode") == "tun":
            write_state(guard.SHARED / "tun-status.json", state)
        # The compatibility file is in a user-writable tree. Never write there with an elevated token.
        with guard.filtered_user_for_status() as medium:
            if medium:
                try:
                    write_state(STATE, state)
                except OSError:
                    pass
    else:
        write_state(STATE, state)


def active_event(write=True, name=EVENT):
    handle = K.OpenEventW(0x00100002 if write else 0x00100000, False, name)
    if not handle and ctypes.get_last_error() == 5:
        raise RuntimeError("The active SGFG session requires the same Windows privilege level.")
    return handle


class StopEventSecurity(ctypes.Structure):
    _fields_ = [("length", wt.DWORD), ("descriptor", wt.LPVOID), ("inherit", wt.BOOL)]


def stop_event_name(session, generation=None):
    if session_id(session) is None or (generation is not None and session_id(generation) is None):
        raise ValueError("Invalid SGFG Stop identity.")
    if generation is None:
        return EVENT + "-ProxyStop-" + session
    return EVENT + "-ProtectedStop-" + session + "-" + generation


def create_stop_event(session, generation=None):
    # Split-token medium instances do not have enabled Administrators SID.
    # Protected Stop objects must not be writable by a medium account merely
    # because it can read the session and generation in status.
    name = stop_event_name(session, generation)
    descriptor = wt.LPVOID()
    if generation is not None:
        convert = guard.api(guard.A, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                            wt.BOOL, wt.LPCWSTR, wt.DWORD, ctypes.POINTER(wt.LPVOID), ctypes.POINTER(wt.DWORD))
        if not convert("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs = StopEventSecurity(ctypes.sizeof(StopEventSecurity), descriptor, False)
        ctypes.set_last_error(0)
        handle = K.CreateEventW(ctypes.byref(attrs) if descriptor else None, True, False, name)
        error = ctypes.get_last_error()
    finally:
        if descriptor:
            K.LocalFree(descriptor)
    if not handle:
        raise ctypes.WinError(error)
    if error == 183:  # Never accept a pre-existing, potentially foreign object.
        K.CloseHandle(handle)
        raise RuntimeError("The scoped SGFG Stop event already exists.")
    return handle


def stop_requested(liveness, scoped, tun, timeout):
    if tun:
        outcome = win.WaitForSingleObject(scoped, timeout)
        if outcome == 0:
            return True
    else:
        # Setup's existing, verified proxy-only quiescence may signal the
        # generic event; explicit UI proxy Stop uses only its scoped event.
        outcome = win.WaitForMultipleObjects((liveness, scoped), False, timeout)
        if outcome in (0, 1):
            return True
    if outcome != 258:  # WAIT_TIMEOUT
        raise RuntimeError("Unable to monitor the SGFG Stop event.")
    return False


TUN_STOP_GUARDS = frozenset(("ARMING", "ACTIVE", "STOPPING"))
PROTECTED_GUARDS = TUN_STOP_GUARDS | {"LOCKED"}
LIVE_PHASES = frozenset(("starting", "running", "switching", "reloading", "stopping"))


def session_id(value):
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) else None


def stop_identity(snapshot):
    """Bind a protected completion to the supervisor session current at the click."""
    if snapshot.get("mode") != "tun":
        return None
    session = session_id(snapshot.get("session"))
    generation = snapshot.get("generation")
    if session is None or generation is not None and session_id(generation) is None:
        return None
    return session, generation


def protected_stop_receipt(machine):
    """Supply a completed receipt only from the permission-protected machine file."""
    identity = stop_identity(machine)
    if (identity is None or identity[1] is None or machine.get("phase") != "stopped" or
            machine.get("authenticated") is not False or machine.get("guard") != "IDLE" or
            machine.get("stopStage") != "complete"):
        return None
    return {"session": identity[0], "generation": identity[1]}


def stop_verdict(observed, installed, was_active, protected, expected, receipt):
    if observed == "LOCKED":
        return 2, "SGFG TUN quarantine remains. Use explicit Recover Network after the supervisor and adapter stop."
    if observed != "IDLE" and (installed or observed != "OFFLINE"):
        return 1, "SGFG stop is not confirmed. Guard state: " + observed + ". Check status before retrying or recovering."
    if was_active and protected:
        completed = protected_stop_receipt(receipt)
        if (expected is None or completed is None or completed["session"] != expected[0] or
                (expected[1] is not None and completed["generation"] != expected[1])):
            return 1, "SGFG Guard is IDLE, but clean shutdown of the requested protected session was not verified."
    return 0, "SGFG local session stopped." if was_active else "No local SGFG session is running."


def normalized_guard(observed):
    if observed not in PROTECTED_GUARDS and observed not in ("IDLE", "OFFLINE", "UNAVAILABLE"):
        return "UNAVAILABLE"
    return observed


def stop_guard_status():
    # Read-only retry for a busy channel. Never retry a state-changing Guard operation.
    observed = normalized_guard(guard.status())
    if observed == "UNAVAILABLE":
        time.sleep(0.15)
        observed = normalized_guard(guard.status())
    return observed


def safely_read_state(tun=False):
    try:
        value = read_state(tun=tun)
        return value if isinstance(value, dict) else {}
    except OSError:
        return {}


def known_local_proxy(snapshot):
    return (snapshot.get("mode") == "proxy" and snapshot.get("phase") in LIVE_PHASES | {"error"} and
            session_id(snapshot.get("session")) is not None)


def current_protected_target(observed, expected=None):
    if ROOT != guard.INSTALLED or observed not in TUN_STOP_GUARDS:
        raise RuntimeError("The requested protected TUN session is no longer active. No Stop was sent.")
    machine = safely_read_state(tun=True)
    current = stop_identity(machine)
    if current is None or current[1] is None or machine.get("phase") not in LIVE_PHASES:
        raise RuntimeError("The protected TUN generation is not ready. Refresh status before Stop.")
    if expected is not None and current != expected:
        raise RuntimeError("The protected TUN session changed. No Stop was sent.")
    return current


def wait_for_stop_event_close():
    until = time.monotonic() + 45
    while time.monotonic() < until:
        handle = active_event(write=False)
        if not handle:
            return
        K.CloseHandle(handle)
        time.sleep(0.15)
    raise RuntimeError("The active supervisor has not yet stopped.")


def report_stop(installed, was_active, protected=False, expected=None):
    observed = stop_guard_status()
    receipt = safely_read_state(tun=True) if protected else {}
    code, message = stop_verdict(observed, installed, was_active, protected, expected, receipt)
    print(message, file=sys.stderr if code else sys.stdout)
    return code


def signal_stop(handle):
    if not K.SetEvent(handle):
        raise ctypes.WinError(ctypes.get_last_error())


def stop_protected(expected):
    if ROOT != guard.INSTALLED or not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Protected Stop requires the installed, elevated SGFG Desktop.")
    if not expected or len(expected) != 2 or not all(session_id(x) is not None for x in expected):
        raise ValueError("Invalid protected Stop identity.")
    event = active_event(write=False)
    if not event:
        raise RuntimeError("No local event for the requested protected TUN. No Stop was sent.")
    target = None
    try:
        current_protected_target(normalized_guard(guard.status()), expected)
        target = active_event(write=True, name=stop_event_name(*expected))
        if not target:
            raise RuntimeError("The requested protected Stop event is no longer available.")
        # The open scoped handle can only refer to that exact account and
        # generation, even if the latest machine state changes after this check.
        signal_stop(target)
    finally:
        if target:
            K.CloseHandle(target)
        K.CloseHandle(event)
    wait_for_stop_event_close()
    return report_stop(True, True, True, expected)


def stop_local(before, expected_local=None):
    installed = ROOT == guard.INSTALLED
    event = active_event(write=False)
    was_active = bool(event)
    if not event:
        if expected_local is not None:
            raise RuntimeError("The requested local proxy is no longer active. No Stop was sent.")
        return report_stop(installed, was_active)
    target = None
    try:
        observed = normalized_guard(guard.status()) if installed else normalized_guard(before)
        local = safely_read_state()
        local_now = known_local_proxy(local)
        if installed:
            if before in TUN_STOP_GUARDS or observed in TUN_STOP_GUARDS:
                raise RuntimeError("The protected session changed before Stop; use its protected Stop control.")
            if not local_now or (expected_local is not None and observed != "IDLE"):
                raise RuntimeError("Cannot confirm the current local proxy. No Stop was sent.")
        if expected_local is not None and (not local_now or local.get("session") != expected_local):
            raise RuntimeError("The local proxy session changed. No Stop was sent.")
        if local_now:
            target = active_event(write=True, name=stop_event_name(local["session"]))
        elif not installed and expected_local is None:
            # Callers of the legacy standalone proxy can still use the generic
            # event. Standalone mode cannot create protected TUN.
            target = active_event(write=True)
        if not target:
            raise RuntimeError("The requested local Stop event is no longer available.")
        signal_stop(target)
    finally:
        if target:
            K.CloseHandle(target)
        K.CloseHandle(event)
    wait_for_stop_event_close()
    return report_stop(installed, was_active)


def proxy_event_alive(snapshot):
    if not known_local_proxy(snapshot):
        return False
    try:
        handle = active_event(write=False, name=stop_event_name(snapshot["session"]))
    except (OSError, RuntimeError):
        return False
    if not handle:
        return False
    K.CloseHandle(handle)
    return True


def session_status_snapshot(active, observed):
    # Do not let the per-user compatibility mirror write a machine receipt.
    # An independently observed IDLE Guard is required even for a secured file.
    observed = normalized_guard(observed)
    snapshot = safely_read_state()
    receipt = None
    if ROOT == guard.INSTALLED and observed in PROTECTED_GUARDS | {"IDLE", "UNAVAILABLE"}:
        machine = safely_read_state(tun=True)
        if observed == "IDLE":
            receipt = protected_stop_receipt(machine)
        elif machine.get("mode") == "tun" and (not active or snapshot.get("mode") != "proxy" or observed in PROTECTED_GUARDS):
            snapshot = machine
    snapshot = dict(snapshot)
    snapshot.pop("lastProtectedStop", None)
    if receipt is not None:
        snapshot["lastProtectedStop"] = receipt
    if not active and snapshot.get("mode") == "proxy" and snapshot.get("phase") in LIVE_PHASES:
        snapshot["phase"] = "stopped"
    mode = snapshot.get("mode")
    installed = ROOT == guard.INSTALLED
    proxy_active = (active and mode == "proxy" and
                    (observed == "IDLE" or not installed and observed == "OFFLINE") and
                    proxy_event_alive(snapshot))
    epoch = stop_identity(snapshot)
    compatible = (epoch is not None and epoch[1] is not None and observed == "ACTIVE") or proxy_active
    snapshot["authenticated"] = (active and compatible and snapshot.get("phase") == "running" and
                                 snapshot.get("authenticated") is True)
    # Generic liveness still inhibits starting a second instance. The local
    # mirror cannot assert that its exact ProxyStop object actually exists.
    return {**snapshot, "active": active, "guard": observed, "localProxyActive": proxy_active}


def mark_stopping(state, stage):
    state.update(phase="stopping", authenticated=False, stopStage=stage)
    # A status-file sharing failure must not veto HOLD or delay child retirement.
    try:
        save_state(state)
    except OSError:
        pass


def finish_normal_stop(state, children, channel):
    mark_stopping(state, "retire")
    for child in reversed(children):
        stop_child(child)
    if state.get("mode") == "tun" and channel is None:
        mark_stopping(state, "release")
        raise RuntimeError("Protected TUN has no verified Guard lease to release.")
    if channel:
        mark_stopping(state, "release")
        if channel.request("RELEASE") != "IDLE":
            raise RuntimeError("Guard did not confirm IDLE after RELEASE.")
        state["guard"] = "IDLE"  # Authenticated acknowledgement on the original lease.
    state.update(phase="stopped", authenticated=False, stopStage="complete")


def record_supervisor_error(state, error, pending_id=None):
    message = str(error)
    stage = state.get("stopStage")
    if stage in ("hold", "retire", "release", "complete"):
        # Use allowlisted stages and errors, not child arguments or configuration.
        if message == "SGFG Guard response timed out.":
            code = "guard-response-timeout"
        elif message in ("SGFG Guard connection closed.", "SGFG Guard connection lost."):
            code = "guard-connection-lost"
        elif stage == "retire":
            code = "child-retirement-failed"
        else:
            code = "guard-not-confirmed"
        state["stopCode"] = code
        message = "SGFG stop incomplete (%s/%s). Check Guard; recover explicitly only if LOCKED." % (stage, code)
    state.update(phase="error", authenticated=False, error=message)
    if pending_id:
        state["switch_result"] = {"id": pending_id, "ok": False, "error": message}


SWITCH_KEY = r"Software\SGFGDesktop"


def requested_switch(session, previous):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, SWITCH_KEY) as key:
            raw, kind = winreg.QueryValueEx(key, "NodeSwitchRequest")
    except FileNotFoundError:
        return None
    if kind != winreg.REG_SZ or not isinstance(raw, str) or len(raw) > 90:
        return None
    parts = raw.split(":")
    if len(parts) != 3:
        return None
    owner, request, node = parts
    if (owner != session or request == previous or not re.fullmatch(r"[a-f0-9]{32}", request)
            or not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,23}", node)):
        return None
    return request, node


def switch_node(target):
    mg.node_id(target)
    handle = active_event(write=False)
    if not handle:
        raise RuntimeError("SGFG is stopped. Use SGFG.cmd start --node " + target + ".")
    K.CloseHandle(handle)
    create_mutex = guard.api(K, "CreateMutexW", wt.HANDLE, wt.LPVOID, wt.BOOL, wt.LPCWSTR)
    release_mutex = guard.api(K, "ReleaseMutex", wt.BOOL, wt.HANDLE)
    mutex = create_mutex(None, False, EVENT + "-NodeSwitch")
    if not mutex:
        raise ctypes.WinError(ctypes.get_last_error())
    held = False
    try:
        held = win.WaitForSingleObject(mutex, 0) in (0, 0x80)
        if not held:
            raise RuntimeError("A node selection is already in progress.")
        g = guard.status()
        if g not in ("IDLE", "ACTIVE", "OFFLINE"):
            raise RuntimeError("Guard is " + g + ". Wait for a ready session.")
        tun = g == "ACTIVE"
        state = read_state(tun)
        session = state.get("session", "")
        if state.get("mode") == "tun" and g != "ACTIVE":
            raise RuntimeError("TUN must have an active guard before switching nodes.")
        if state.get("phase") != "running" or not re.fullmatch(r"[a-f0-9]{32}", session):
            raise RuntimeError("The current SGFG session is not ready for node selection.")
        if state.get("node") == target:
            print("Already connected to node " + target + ".")
            return 0
        request = uuid.uuid4().hex
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, SWITCH_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "NodeSwitchRequest", 0, winreg.REG_SZ, session + ":" + request + ":" + target)
        end = time.monotonic() + 95
        while time.monotonic() < end:
            snapshot = read_state(tun)
            if snapshot.get("session") != session:
                raise RuntimeError("The SGFG session changed during node selection.")
            reply = snapshot.get("switch_result", {})
            if reply.get("id") == request:
                if not reply.get("ok"):
                    raise RuntimeError(reply.get("error", "Node switch failed."))
                print("Connected to node " + target + ".")
                return 0
            if snapshot.get("phase") in ("error", "stopped"):
                raise RuntimeError(snapshot.get("error") or "The session ended during node selection.")
            time.sleep(0.15)
        raise RuntimeError("Node selection timed out. Check SGFG.cmd status before retrying.")
    finally:
        if held:
            release_mutex(mutex)
        K.CloseHandle(mutex)


def port_free(port, kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind(("127.0.0.1", port))


def log_reader(stream, which, counts, ready, errors, trace=None):
    for line in iter(stream.readline, b""):
        line = re.sub(r"\x1b\[[0-9;]*m", "", line.decode("utf-8", "replace")).strip()
        if trace is not None and which == "sing":
            trace.accept(line)
        line = line.lower()
        if which == "omhy":
            if '"msg":"connected to server"' in line or '"msg":"connected"' in line:
                ready.set()
            if '"level":"fatal"' in line or '"level":"error"' in line:
                for token in ("timeout", "certificate", "authentication", "unauthorized", "connection refused",
                              "network is unreachable", "failed to read client config", "failed to parse", "bind"):
                    if token in line:
                        errors.append("OMHY: " + token)
                        break
                else:
                    errors.append("OMHY: connection or configuration failed")
        else:
            for tag in ("omhy", "direct", "node-physical"):
                if "[" + tag + "]" in line and "outbound" in line:
                    proto = "udp" if "packet connection" in line else "tcp" if "outbound connection" in line else ""
                    if proto:
                        counts[tag + "_" + proto] += 1
            if "fatal" in line:
                errors.append("sing-box: startup failed")
    stream.close()


def supervise(label, tun):
    event = K.CreateEventW(None, True, False, EVENT)
    if not event:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == 183:
        K.CloseHandle(event)
        return
    children, errors = [], collections.deque(maxlen=5)
    job, channel, scoped_event = None, None, None
    armed_index = None
    normal_stop = False
    counts, ready = collections.Counter(), threading.Event()
    state = {"phase": "starting", "mode": "tun" if tun else "proxy", "supervisor": os.getpid(),
             "session": uuid.uuid4().hex, "authenticated": False}
    pending_id, handled_id = None, None
    profile = mg.profile(sys.modules[__name__], tun)
    next_update, update_thread = time.monotonic() + 30, None

    def update_geo():
        try:
            profile.update_geo(proxy="http://127.0.0.1:%d" % FRONT if tun else None)
        except (OSError, RuntimeError, ValueError):
            pass  # The updater keeps its actionable error and retry time in geo.json.

    def launch(args, kind, stdin=sp.DEVNULL):
        proc = sp.Popen(args, stdin=stdin, stdout=sp.DEVNULL, stderr=sp.PIPE, cwd=ROOT,
                        creationflags=sp.CREATE_NEW_PROCESS_GROUP)
        children.append(proc)
        if not K.AssignProcessToJobObject(job, int(proc._handle)):
            raise ctypes.WinError(ctypes.get_last_error())
        threading.Thread(target=log_reader, args=(proc.stderr, kind, counts, ready, errors, trace), daemon=True).start()
        return proc

    try:
        if tun and ROOT != guard.INSTALLED:
            raise RuntimeError("Install SGFG Desktop, then start its protected TUN entry.")
        if not tun:
            scoped_event = create_stop_event(state["session"])
        save_state(state)
        job = child_job()
        selected, node = read_node(label)
        while True:
            ready = threading.Event()
            errors = collections.deque(maxlen=5)
            state.update(node=selected, authenticated=False, phase="switching" if pending_id else "starting")
            network = windows_network()
            if channel is not None and network.get("index") != armed_index:
                raise RuntimeError("The physical uplink changed during node selection.")
            if tun and network["clashTun"]:
                raise RuntimeError("Mihomo owns a default route. Use the local proxy mode while it is active.")
            if tun and not ctypes.windll.shell32.IsUserAnAdmin():
                raise RuntimeError("Windows administrator rights are required for TUN.")
            bind_deadline = time.monotonic() + (6 if "generation" in state else 0)
            while True:
                try:
                    for port, kind in [(FRONT, socket.SOCK_STREAM), (BACK, socket.SOCK_STREAM), (WIRE, socket.SOCK_DGRAM)]:
                        port_free(port, kind)
                    break
                except OSError:
                    if time.monotonic() >= bind_deadline:
                        raise
                    time.sleep(0.1)
            if hashlib.sha256(OMHY.read_bytes()).hexdigest() != OMHY_SHA:
                raise RuntimeError("OMHY v1.4.0 release hash mismatch.")
            config, transport = make_configs(node, network, tun, uuid.uuid4().hex, state)
            check_config(config)
            # Each stderr reader retains its own generation's collector; late log
            # records from a superseded core must never be attributed to the new one.
            trace = mg.Connections()
            trace.configure(json.loads(config), tun)
            state["generation"] = uuid.uuid4().hex
            if tun:
                if scoped_event:
                    K.CloseHandle(scoped_event)
                    scoped_event = None
                scoped_event = create_stop_event(state["session"], state["generation"])
            state["traceStatus"] = "pending"
            state.pop("policyError", None)
            if tun and channel is None:
                channel = guard.Channel()
                if channel.request("ARM " + str(network["index"])) != "ARMING":
                    raise RuntimeError("Could not establish persistent SGFG quarantine.")
                armed_index = network["index"]
                mg.cleanup_tun_traces(sys.modules[__name__], state["session"], previous=True)
                state["guard"] = "ARMING"
                save_state(state)
            sing = launch([str(SING), "run", "-c", "stdin"], "sing", sp.PIPE)
            sing.stdin.write(config)
            sing.stdin.close()
            until = time.monotonic() + 12
            while True:
                if sing.poll() is not None:
                    raise RuntimeError("sing-box exited during startup.")
                try:
                    with socket.create_connection(("127.0.0.1", FRONT), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() >= until:
                        raise RuntimeError("sing-box listener did not start.")
                    time.sleep(0.1)
            if channel:
                if channel.request("READY " + str(sing.pid)) != "ACTIVE":
                    raise RuntimeError("Guard did not verify the TUN and backend.")
                state["guard"] = "ACTIVE"
            name = r"\\.\pipe\SGFG-" + uuid.uuid4().hex + ".json"
            pipe = win.CreateNamedPipe(name, 2 | win.FILE_FLAG_FIRST_PIPE_INSTANCE | win.FILE_FLAG_OVERLAPPED,
                                       8, 1, 8192, 8192, 5000, 0)
            try:
                core = launch([str(OMHY), "client", "-c", name, "-f", "json", "-l", "info"], "omhy")
            except BaseException:
                win.CloseHandle(pipe)
                raise
            send_config_pipe(pipe, core, transport)
            del transport, config, node
            state.update(sing=sing.pid, omhy=core.pid, interface=network["name"], port=FRONT)
            save_state(state)
            until = time.monotonic() + 24
            next_node = None
            next_guard_ping = 0.0
            next_check, last_trace, next_trace = 0, -1, 0
            while not stop_requested(event, scoped_event, tun, 250):
                if any(p.poll() is not None for p in children):
                    time.sleep(0.1)
                    raise RuntimeError(errors[-1] if errors else "A child process exited.")
                if channel and time.monotonic() >= next_guard_ping:
                    if channel.request("PING") != "ACTIVE":
                        raise RuntimeError("SGFG TUN guard is no longer active.")
                    next_guard_ping = time.monotonic() + 1.0
                if state["phase"] != "running":
                    if ready.is_set():
                        try:
                            with socket.create_connection(("127.0.0.1", BACK), timeout=0.5):
                                state["phase"] = "running"
                                state.setdefault("since", time.time())
                                if pending_id:
                                    state["switch_result"] = {"id": pending_id, "node": selected, "ok": True}
                                    state.pop("switch_target", None)
                                    pending_id = None
                        except (ConnectionRefusedError, TimeoutError):
                            pass
                    if state["phase"] != "running" and time.monotonic() >= until:
                        raise RuntimeError("OMHY v1.4.0 handshake or SOCKS startup timed out.")
                latest = dict(counts)
                if state.get("flows") != latest or state["phase"] == "running" and not state.get("authenticated"):
                    state.update(flows=latest, authenticated=state["phase"] == "running")
                    save_state(state)
                if state["phase"] == "running":
                    now = time.monotonic()
                    if now >= next_trace:
                        next_trace = now + 1
                        try:
                            last_trace = mg.publish_connections(sys.modules[__name__], state, trace, last_trace)
                            delivery = "published"
                        except OSError:
                            delivery = "write-error"  # Retry the same snapshot on the next tick.
                        if delivery != state.get("traceStatus"):
                            state["traceStatus"] = delivery
                            try:
                                save_state(state)
                            except OSError:
                                pass  # Optional diagnostic reporting must not break connectivity.
                    if now >= next_update and (update_thread is None or not update_thread.is_alive()):
                        next_update = now + 300
                        update_thread = threading.Thread(target=update_geo, daemon=True)
                        update_thread.start()
                    order = requested_switch(state["session"], handled_id)
                    if order:
                        handled_id, target = order
                        if target == selected:
                            state["switch_result"] = {"id": handled_id, "node": selected, "ok": True}
                            save_state(state)
                            continue
                        try:
                            next_node = read_node(target)
                        except (OSError, ValueError, KeyError):
                            state["switch_result"] = {"id": handled_id, "ok": False, "error": "Target profile is unavailable."}
                            save_state(state)
                            continue
                        pending_id = handled_id
                        state.update(phase="switching", authenticated=False, switch_target=target)
                        save_state(state)
                        break
                    if now >= next_check:
                        next_check = now + 5
                        try:
                            current = mg.digest(profile.policy())[:16] + "/" + profile.geo()["active"]
                            if current != state["policyVersion"]:
                                candidate = read_node(selected)
                                check_config(make_configs(candidate[1], network, tun, uuid.uuid4().hex)[0])
                                next_node = candidate
                                state.update(phase="reloading", authenticated=False)
                                save_state(state)
                                break
                        except (KeyError, OSError, ValueError, RuntimeError, sp.SubprocessError) as e:
                            if state.get("policyError") != str(e):
                                state["policyError"] = str(e)[:350]
                                save_state(state)
            if next_node is None:
                mark_stopping(state, "hold" if channel else "retire")
            if channel:
                if any(p.poll() is not None for p in children):
                    raise RuntimeError("A child exited during the disconnect request.")
                if channel.request("HOLD") != "STOPPING":
                    raise RuntimeError("Could not seal TUN before normal stop.")
                state["guard"] = "STOPPING"
            if next_node is None:
                normal_stop = True
                break

            # HOLD has removed live TUN exceptions. NEXT keeps the same persistent
            # barrier while the old backend exits and the new one takes its place.
            for child in reversed(children):
                stop_child(child)
            children.clear()
            state.pop("sing", None)
            state.pop("omhy", None)
            if stop_requested(event, scoped_event, tun, 0):
                normal_stop = True
                break
            if channel:
                if channel.request("NEXT") != "ARMING":
                    raise RuntimeError("The guard did not retain quarantine for the next node.")
                state["guard"] = "ARMING"
            selected, node = next_node
            save_state(state)
    except Exception as exc:
        record_supervisor_error(state, exc, pending_id)
    finally:
        try:
            if normal_stop:
                finish_normal_stop(state, children, channel)
            else:
                if channel:
                    channel.close()  # lease loss withdraws live exceptions; persistent blocks stay
                    channel = None
                for child in reversed(children):
                    stop_child(child)
        except Exception as exc:
            if state.get("phase") != "error":
                record_supervisor_error(state, exc, pending_id)
        finally:
            try:
                if channel:
                    try:
                        channel.close()
                    except OSError as exc:
                        if state.get("phase") != "error":
                            record_supervisor_error(state, exc, pending_id)
                if job:
                    K.CloseHandle(job)
                if tun:
                    if state.get("phase") != "stopped":
                        state["guard"] = guard.status()
                    if armed_index is not None:
                        # Optional diagnostics run AFTER Guard isolate/release and
                        # child-job teardown, and remove only this session's file.
                        try:
                            mg.cleanup_tun_traces(sys.modules[__name__], state["session"])
                        except OSError:
                            pass
                save_state(state)
            finally:
                if scoped_event:
                    K.CloseHandle(scoped_event)
                K.CloseHandle(event)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "manage":
        req = sys.stdin.buffer.read(1_000_001)
        if len(req) > 1_000_000:
            raise ValueError("管理请求过大。")
        result = mg.execute(sys.modules[__name__], sys.argv[2], json.loads(req or b"{}"))
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if sys.argv[1:] == ["sync-protected"]:
        print(json.dumps(mg.sync_protected(sys.modules[__name__])))
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("action", nargs="?", default="start", choices=["start", "stop", "status", "check", "serve", "recover", "switch"])
    parser.add_argument("--node", type=lambda v: mg.node_id(v.upper()))
    parser.add_argument("--tun", action="store_true")
    parser.add_argument("--stop-identity", nargs=2, metavar=("SESSION", "GENERATION"))
    parser.add_argument("--local-session")
    argv = sys.argv[1:]
    if len(argv) == 2 and argv[0] == "switch" and not argv[1].startswith("--"):
        argv = ["switch", "--node", argv[1]]
    args = parser.parse_args(argv)
    if args.stop_identity and (args.action != "stop" or not args.tun or
                               any(session_id(x) is None for x in args.stop_identity)):
        parser.error("--stop-identity requires stop --tun and two exact session IDs.")
    if args.local_session is not None and (args.action != "stop" or args.tun or session_id(args.local_session) is None):
        parser.error("--local-session requires local stop and an exact session ID.")
    if args.action == "switch":
        if not args.node or args.tun:
            parser.error("Use SGFG.cmd switch NODE.")
        return switch_node(args.node)
    if args.action == "serve":
        if args.tun and ROOT != guard.INSTALLED:
            raise RuntimeError("Protected TUN requires the installed SGFG Desktop.")
        supervise(args.node, args.tun)
        return 0
    if args.action == "recover":
        exe = guard.INSTALLED / "SGFG-Desktop.exe"
        if not exe.is_file():
            raise RuntimeError("SGFG Guard is not installed.")
        return sp.call([str(exe), "recover"])
    if args.action == "check":
        _, node = read_node(args.node)
        network = windows_network()
        for mode in (False, True):
            check_config(make_configs(node, network, mode, "validation-only")[0])
        print("sing-box 1.14.7: mixed and TUN configuration checks passed.")
        return 0
    if args.action == "start" and args.tun and not ctypes.windll.shell32.IsUserAnAdmin():
        exe = guard.INSTALLED / "SGFG-Desktop.exe"
        if not exe.is_file():
            raise RuntimeError("Install SGFG Desktop before starting TUN.")
        return sp.call([str(exe), "start-tun", args.node or read_node(None)[0]])
    if args.action == "stop":
        before = normalized_guard(guard.status())
        if args.local_session is not None:
            return stop_local(before, expected_local=args.local_session)
        if args.tun or before in TUN_STOP_GUARDS:
            expected = current_protected_target(before, tuple(args.stop_identity) if args.stop_identity else None)
            if not ctypes.windll.shell32.IsUserAnAdmin():
                return sp.call([str(guard.INSTALLED / "SGFG-Desktop.exe"), "stop-tun", *expected])
            return stop_protected(expected)
        return stop_local(before)
    event = active_event(write=False)
    if args.action == "status":
        if event:
            K.CloseHandle(event)
        print(json.dumps(session_status_snapshot(bool(event), guard.status()), ensure_ascii=False))
        return 0
    if event:
        K.CloseHandle(event)
        existing = read_state(tun=guard.status() in ("ARMING", "ACTIVE", "STOPPING"))
        print(json.dumps(existing, ensure_ascii=False))
        if existing.get("mode") != ("tun" if args.tun else "proxy") or (args.node and args.node != existing.get("node")):
            print("Use switch to change the node. Stop first to change the input mode.")
            return 2
        return 0 if existing.get("phase") == "running" else 2
    if args.tun and ROOT != guard.INSTALLED:
        raise RuntimeError("Install SGFG Desktop before starting protected TUN.")
    observed = guard.status()
    if observed in ("LOCKED","ARMING","ACTIVE","STOPPING","UNAVAILABLE") or (observed == "OFFLINE" and ROOT == guard.INSTALLED):
        raise RuntimeError("SGFG Guard is " + observed + ". Inspect status or explicitly recover first.")
    command = [sys.executable]
    if ROOT == guard.INSTALLED:
        command.extend(["-I","-B","-S"])
    command.extend([str(Path(__file__).resolve()), "serve"])
    if args.node:
        command.extend(["--node", args.node])
    if args.tun:
        command.append("--tun")
    startup = sp.STARTUPINFO()
    startup.dwFlags |= sp.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    proc = sp.Popen(command, close_fds=True, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                    creationflags=sp.CREATE_NEW_CONSOLE, startupinfo=startup)
    end = time.monotonic() + 100
    while time.monotonic() < end:
        state = read_state(tun=args.tun)
        if state.get("supervisor") == proc.pid and state.get("phase") in ("running", "error"):
            print(json.dumps(state, ensure_ascii=False))
            return 0 if state["phase"] == "running" else 1
        if proc.poll() is not None:
            raise RuntimeError("The SGFG supervisor exited before publishing its state.")
        time.sleep(0.2)
    raise RuntimeError("Startup is incomplete. See SGFG.cmd status.")


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError, sp.SubprocessError) as err:
        print(err, file=sys.stderr)
        sys.exit(1)
