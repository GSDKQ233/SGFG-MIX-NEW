"""Per-node health probes using temporary authenticated loopback listeners."""
import concurrent.futures
import hashlib
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import subprocess
import threading
import time
import uuid


def take(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise OSError("SOCKS 连接已结束。")
        data.extend(chunk)
    return bytes(data)


def address(host):
    try:
        ip = ipaddress.ip_address(host)
        return bytes([1 if ip.version == 4 else 4]) + ip.packed
    except ValueError:
        b = host.encode("idna")
        return bytes([3, len(b)]) + b


def socks_failure(version, code):
    if version != 5:
        return OSError("收到非 SOCKS5 响应。")
    # REP 0x04 is host unreachable. It does not say whether the local
    # interface, remote node, or destination lacks usable IPv6.
    if code == 4:
        return OSError("SOCKS5 返回 4：目标主机不可达。")
    reasons = {1: "代理服务器内部错误", 2: "规则不允许这次连接", 3: "网络不可达",
               5: "连接被拒绝", 6: "连接超时", 7: "不支持该命令", 8: "不支持该地址类型"}
    return OSError("SOCKS5 返回 %d：%s。" % (code, reasons.get(code, "未知错误")))


def socks(port, key, command, host, remote_port):
    s = socket.create_connection(("127.0.0.1", port), timeout=6)
    try:
        s.sendall(b"\x05\x01\x02")
        if take(s, 2) != b"\x05\x02":
            raise OSError("探针认证方式不匹配。")
        password = key.encode()
        s.sendall(b"\x01\x04sgfg" + bytes([len(password)]) + password)
        if take(s, 2) != b"\x01\x00":
            raise OSError("探针认证失败。")
        s.sendall(bytes([5, command, 0]) + address(host) + struct.pack("!H", remote_port))
        v, rc, _, at = take(s, 4)
        if v != 5 or rc:
            raise socks_failure(v, rc)
        if at == 1:
            bind = socket.inet_ntop(socket.AF_INET, take(s, 4))
        elif at == 4:
            bind = socket.inet_ntop(socket.AF_INET6, take(s, 16))
        elif at == 3:
            bind = take(s, take(s, 1)[0]).decode("ascii")
        else:
            raise OSError("未知地址类型。")
        return s, (bind, struct.unpack("!H", take(s, 2))[0])
    except BaseException:
        s.close()
        raise


def https(port, key, v6):
    host = "one.one.one.one" if v6 else "example.com"
    with socks(port, key, 1, "2606:4700:4700::1111" if v6 else host, 443)[0] as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
            with tls.makefile("rb") as response:
                status = response.readline(400).decode("ascii", "replace").split()
            if len(status) < 2 or not status[0].startswith("HTTP/") or not status[1].isdigit():
                raise OSError("缺少 HTTPS 响应。")
            return "HTTP " + status[1]


def udp(port, key):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(6)
        stream, relay = socks(port, key, 3, *sock.getsockname())
        with stream:
            if relay[0] not in ("127.0.0.1", "0.0.0.0"):
                raise OSError("探针 UDP 中继地址无效。")
            tag = secrets.token_bytes(2)
            hdr = b"\0\0\0" + address("1.1.1.1") + struct.pack("!H", 53)
            question = b"\x07example\x03com\0\0\x01\0\x01"
            sock.sendto(hdr + tag + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question, ("127.0.0.1", relay[1]))
            data, origin = sock.recvfrom(4096)
            answer = data[len(hdr):]
            if (origin != ("127.0.0.1", relay[1]) or not data.startswith(hdr) or len(answer) < 12
                    or answer[:2] != tag or not answer[2] & 128 or answer[3] & 15 or not int.from_bytes(answer[6:8], "big")
                    or answer[12:12 + len(question)] != question):
                raise OSError("DNS 应答不匹配。")
            return "收到匹配的 DNS 应答"


def probe_routing(sg, generated, port):
    """Keep only the local node transport, not application listeners or DNS routing."""
    listener = sg.required_tag(generated["inbounds"], "node-wire")
    physical = sg.required_tag(generated["outbounds"], "node-physical")
    dns = generated["dns"]
    bootstrap = sg.required_tag(dns["servers"], "bootstrap")
    resolver = physical.get("domain_resolver")
    resolver = resolver.get("server") if isinstance(resolver, dict) else resolver
    if (physical.get("type") != "direct" or physical.get("detour") or resolver not in (None, "", "bootstrap")
            or bootstrap.get("detour") or bootstrap.get("domain_resolver") not in (None, "")):
        raise ValueError("独立节点检测需要独立的 node-physical 出口和 bootstrap 解析器。")
    # make_configs prepends this node-specific wire rule; application policy
    # rules and any DNS rules depending on removed servers/rule sets do not
    # belong in the separate diagnostic process.
    wire_rule = generated["route"]["rules"][0]
    probe_dns = dict(dns, servers=[bootstrap], final="bootstrap")
    probe_dns.pop("rules", None)
    return {
        # Keep the profile's trust store for an encrypted bootstrap, but never
        # start unrelated experimental listeners, services or time sync.
        **({"certificate": generated["certificate"]} if "certificate" in generated else {}),
        "inbounds": [dict(listener, listen_port=port)],
        "outbounds": [physical],
        "route": {"rules": [wire_rule], "final": "node-physical"},
        "dns": probe_dns,
    }


def probe(sg, label):
    if sg.guard.status() not in ("IDLE", "OFFLINE"):
        raise RuntimeError("独立节点检测需要 SGFG 守护处于空闲状态。")
    _, node = sg.read_node(label)
    network = sg.windows_network()
    if hashlib.sha256(sg.OMHY.read_bytes()).hexdigest() != sg.OMHY_SHA:
        raise ValueError("OMHY 校验失败。")
    key = secrets.token_hex(18)
    config, transport = sg.make_configs(node, network, False, key)
    c, t = json.loads(config), json.loads(transport)
    def free(kind):
        with socket.socket(socket.AF_INET, kind) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
    port, wire = free(socket.SOCK_STREAM), free(socket.SOCK_DGRAM)
    c = probe_routing(sg, c, wire)
    t["server"] = "127.0.0.1:%d" % wire
    t["socks5"]["listen"] = "127.0.0.1:%d" % port
    sg.check_config(json.dumps(c).encode())
    job, children = sg.child_job(), []
    def launch(args, inp, err):
        p = subprocess.Popen(args, stdin=inp, stdout=subprocess.DEVNULL, stderr=err, cwd=sg.ROOT,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        children.append(p)
        if not sg.K.AssignProcessToJobObject(job, int(p._handle)):
            raise OSError("无法隔离测试进程。")
        return p
    report = {k: "未测试" for k in ("handshake", "https", "udp", "ipv6")}
    try:
        sing = launch([str(sg.SING), "run", "-c", "stdin"], subprocess.PIPE, subprocess.DEVNULL)
        sing.stdin.write(json.dumps(c).encode())
        sing.stdin.close()
        name = r"\\.\pipe\SGFG-Health-" + uuid.uuid4().hex + ".json"
        pipe = sg.win.CreateNamedPipe(name, 2 | sg.win.FILE_FLAG_FIRST_PIPE_INSTANCE | sg.win.FILE_FLAG_OVERLAPPED,
                                      8, 1, 8192, 8192, 5000, 0)
        try:
            core = launch([str(sg.OMHY), "client", "-c", name, "-f", "json", "-l", "info"], subprocess.DEVNULL, subprocess.PIPE)
        except BaseException:
            sg.win.CloseHandle(pipe)
            raise
        ready = threading.Event()
        threading.Thread(target=sg.log_reader, args=(core.stderr, "omhy", {}, ready, []), daemon=True).start()
        start = time.monotonic()
        sg.send_config_pipe(pipe, core, json.dumps(t).encode())
        while not ready.wait(.15):
            if sing.poll() is not None:
                report["handshake"] = "未确认握手：本地路由进程已退出"
                return report
            if core.poll() is not None:
                report["handshake"] = "未确认握手：本地 OMHY 进程已退出"
                return report
            if time.monotonic() - start > 20:
                report["handshake"] = "未确认握手：等待超时"
                return report
        report["handshake"] = "%d ms" % ((time.monotonic() - start) * 1000)
        def attempt(fn, *args):
            try:
                return fn(port, key, *args)
            except (OSError, ValueError) as e:
                return "失败 · " + str(e)[:110]
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            jobs = {k: pool.submit(attempt, fn, *args) for k, fn, args in (
                ("https", https, [False]), ("udp", udp, []), ("ipv6", https, [True]))}
            report.update({k: job.result() for k, job in jobs.items()})
        return report
    finally:
        sg.K.CloseHandle(job)
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)

