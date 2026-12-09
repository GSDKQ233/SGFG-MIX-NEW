"""Managed routing profiles for the SGFG Windows desktop."""
import base64
import contextlib
import hashlib
import ipaddress
import json
import msvcrt
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
import uuid

TAGS = ("geoip-cn", "geoip-private", "geoip-cloudflare", "geosite-cn", "geosite-private")
API = "https://api.github.com/repos/MetaCubeX/meta-rules-dat"
RAW = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat"
CDN = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@"
SOURCES = ("auto", "github-api", "github-raw", "jsdelivr")
BASE = "packaged"
PROBES = {
    "geoip-cn": (("223.5.5.5", True), ("2400:3200::1", True), ("8.8.8.8", False)),
    "geoip-private": (("192.168.1.1", True), ("8.8.8.8", False)),
    "geoip-cloudflare": (("1.1.1.1", True), ("2606:4700:4700::1111", True)),
    "geosite-cn": (("www.baidu.com", True), ("openai.com", False)),
    "geosite-private": (("localhost", True),),
}
MATCHERS = ("domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr",
            "process_name", "process_path_regex", "rule_set")
INTERVALS = (6, 12, 24, 72, 168)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def read_bytes(path, limit=2_000_000):
    try:
        with path.open("rb") as f:
            data = f.read(limit + 1)
    except FileNotFoundError:
        return None
    if len(data) > limit:
        raise ValueError("数据文件超过大小限制。")
    return data


def read(path, fallback, limit=2_000_000):
    data = read_bytes(path, limit)
    return fallback if data is None else json.loads(data.decode("utf-8-sig"))


def atomic(path, data, *, create_parent=True, temp_prefix=".sgfg-"):
    if create_parent:
        path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=temp_prefix, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def lock(path, wait=3):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as f:
        end = time.monotonic() + wait
        while True:
            try:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() >= end:
                    raise RuntimeError("另一项管理操作正在进行，请稍后再试。")
                time.sleep(.1)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def node_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,23}", value):
        raise ValueError("节点标识可使用 1 至 24 个大写字母、数字、下划线或连字符。")
    return value


def hostname(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        name = str(value).rstrip(".").encode("idna").decode("ascii").lower()
        if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in name.split(".")):
            raise ValueError("请输入有效域名或 IP 地址。")
        return name


def verify_policy(p):
    if not isinstance(p, dict) or set(p) != {"rules", "final"} or p["final"] not in ("omhy", "direct"):
        raise ValueError("兜底出口必须为 omhy 或 direct。")
    if not isinstance(p["rules"], list) or len(p["rules"]) > 2000 or len(encode(p)) > 800_000:
        raise ValueError("规则数量或长度超出限制。")
    for i, r in enumerate(p["rules"], 1):
        try:
            kind, = set(r).intersection(MATCHERS)
            action = r["action"]
            if action == "route":
                valid = set(r) == {kind, "action", "outbound"} and r["outbound"] in ("omhy", "direct")
            elif action == "resolve":
                valid = kind == "domain_regex" and set(r) == {kind, "action", "server"} and r["server"] == "via-node"
            else:
                valid = action == "reject" and set(r) == {kind, "action"}
            vals = r[kind]
            if not valid or not isinstance(vals, list) or not 1 <= len(vals) <= 256:
                raise ValueError()
            for v in vals:
                if not isinstance(v, str) or not v.strip() or len(v) > 640 or any(ord(ch) < 32 for ch in v):
                    raise ValueError()
                if kind == "rule_set" and v not in TAGS:
                    raise ValueError()
                if kind == "ip_cidr":
                    ipaddress.ip_network(v, strict=False)
        except (KeyError, ValueError, TypeError):
            raise ValueError("第 %d 条规则的条件、动作或值无效。" % i) from None
    return p


def engine_cmd(engine, *args, data=None, timeout=15, cwd=None):
    result = subprocess.run([str(engine), "--disable-color", *map(str, args)], input=data,
                            capture_output=True, timeout=timeout, cwd=cwd,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    out = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
    if result.returncode:
        raise ValueError("sing-box 校验失败。 " + out[-550:])
    return out


def match_set(engine, path, value):
    out = engine_cmd(engine, "rule-set", "match", "-f", "binary", path, value)
    return bool(re.search(r"(?m)^match rules\.\[", out))


def geo_id(s):
    if s != BASE and (not isinstance(s, str) or not re.fullmatch("[a-f0-9]{40}", s)):
        raise ValueError("无效的 Geo 版本。")
    return s


class Profile:
    def __init__(self, base, data, engine):
        self.base, self.data, self.engine = Path(base), Path(data), Path(engine)
        self.policy_file, self.geo_file = self.data / "policy.json", self.data / "geo.json"
        self._poll_cache = None  # (raw SHA-256, canonical revision), never credentials or rule contents

    def default_policy(self):
        r = read(self.base / "sing-box.json", {})["route"]
        return {"rules": r["rules"], "final": r["final"]}

    def policy(self):
        item = read(self.policy_file, {})
        return verify_policy(item["current"]) if "current" in item else self.default_policy()

    def poll_policy_revision(self):
        """Observe the policy on every supervisor check without revalidating identical bytes."""
        raw = read_bytes(self.policy_file)
        if raw is not None:
            fingerprint = hashlib.sha256(raw).digest()
            if self._poll_cache is not None and fingerprint == self._poll_cache[0]:
                return self._poll_cache[1]
            # Validate precisely the bytes that were fingerprinted, not a second read.
            record = json.loads(raw.decode("utf-8-sig"))
            if "current" in record:
                rev = digest(verify_policy(record["current"]))[:16]
                self._poll_cache = (fingerprint, rev)
                return rev
        # The packaged/base template may change independently of policy.json.
        self._poll_cache = None
        return digest(self.default_policy())[:16]

    def geo(self):
        return {"active": BASE, "previous": "", "latest": "", "auto": True, "hours": 24, "checked": 0,
                "retry": 0, "error": "", "source": "auto", "used": "", "fallbacks": [], **read(self.geo_file, {})}

    def directory(self, rev):
        return self.base / "rulesets" if geo_id(rev) == BASE else self.data / "geo" / rev

    def apply(self, config, policy=None, geo=None):
        policy = self.policy() if policy is None else verify_policy(policy)
        geo = self.geo()["active"] if geo is None else geo
        route = config["route"]
        route.update(rules=list(policy["rules"]), final=policy["final"])
        for item in route["rule_set"]:
            if item["tag"] in TAGS:
                item["path"] = str(self.directory(geo) / (item["tag"] + ".srs"))
            elif item["type"] == "local":
                item["path"] = str(self.base / item["path"])
        return digest(policy)[:16] + "/" + geo

    def validate(self, policy, geo=None):
        config = read(self.base / "sing-box.json", {})
        self.apply(config, policy, geo)
        engine_cmd(self.engine, "check", "-c", "stdin", data=encode(config), cwd=self.base)

    def save_policy(self, revision, candidate=None, rollback=False):
        with lock(self.data / "policy.lock"):
            old = self.policy()
            if revision != digest(old):
                raise ValueError("规则已被另一个窗口修改，请刷新后再保存。")
            if rollback:
                candidate = read(self.policy_file, {}).get("previous")
                if candidate is None:
                    raise ValueError("没有可还原的规则。")
            self.validate(candidate)
            if old != candidate:
                atomic(self.policy_file, encode({"current": candidate, "previous": old}))
        return digest(candidate)

    def geo_settings(self, enabled, hours, source="auto"):
        if type(enabled) is not bool or type(hours) is not int or hours not in INTERVALS or source not in SOURCES:
            raise ValueError("无效的更新周期。")
        with lock(self.data / "geo.lock"):
            geo = self.geo()
            geo.update(auto=enabled, hours=hours, source=source, retry=0)
            atomic(self.geo_file, encode(geo))

    def rollback_geo(self):
        with lock(self.data / "geo.lock"):
            geo = self.geo()
            prev = geo["previous"]
            if not prev:
                raise ValueError("没有可回滚的 Geo 版本。")
            self.validate(self.policy(), prev)
            geo.update(active=prev, previous=geo["active"], latest="", auto=False, retry=0, error="")
            atomic(self.geo_file, encode(geo))
        return geo

    def update_geo(self, manual=False, proxy=None):
        g = self.geo()
        def due(g):
            return g["auto"] and time.time() >= (g["retry"] or g["checked"] + g["hours"] * 3600)
        if not manual and not due(g):
            return g
        with lock(self.data / "download.lock", wait=0):
            g = self.geo()
            if not manual and not due(g):
                return g
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy})) if proxy else urllib.request.build_opener()
                def get(url, limit):
                    req = urllib.request.Request(url, headers={"User-Agent": "SGFG-Desktop-Geo/1.2", "Accept": "application/vnd.github+json"})
                    with opener.open(req, timeout=8) as response:
                        data = response.read(limit + 1)
                    if len(data) > limit:
                        raise ValueError("上游文件超过大小限制。")
                    return data
                issues = []
                try:
                    rev = geo_id(json.loads(get(API + "/git/ref/heads/sing", 65536))["object"]["sha"])
                except (OSError, ValueError, KeyError) as e:
                    issues.append("GitHub API 版本查询 · " + str(e)[:90])
                    refs = get("https://github.com/MetaCubeX/meta-rules-dat.git/info/refs?service=git-upload-pack", 2_000_000)
                    head = re.search(rb"([0-9a-f]{40}) refs/heads/sing(?:[\x00\r\n]|$)", refs)
                    if not head:
                        raise ValueError("官方 Git 没有返回 sing 分支。")
                    rev = head[1].decode("ascii")
                if rev == BASE:
                    raise ValueError("上游版本无效。")
                prior = g["active"]
                new_content = rev != prior and rev != g["latest"]
                if new_content:
                    used = self.stage_geo(rev, get, g["source"], issues)
                    new_content = any((self.directory(prior) / (tag + ".srs")).read_bytes() !=
                                      (self.directory(rev) / (tag + ".srs")).read_bytes() for tag in TAGS)
                else:
                    used = g["used"]
                with lock(self.data / "geo.lock"):
                    g = self.geo()
                    if g["active"] != prior or (not manual and not g["auto"]):
                        return g
                    if new_content:
                        self.validate(self.policy(), rev)
                        g.update(previous=g["active"], active=rev)
                    g.update(checked=int(time.time()), latest=rev, retry=0, error="", used=used, fallbacks=issues[-6:])
                    atomic(self.geo_file, encode(g))
                self.prune_geo(g)
                return g
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as e:
                with lock(self.data / "geo.lock"):
                    g = self.geo()
                    g.update(retry=int(time.time()) + 3600, error=str(e)[:300])
                    atomic(self.geo_file, encode(g))
                raise RuntimeError("Geo 更新失败，已保留现用版本。 " + str(e)[:300]) from None

    def stage_geo(self, rev, get, preferred="auto", issues=None):
        dest = self.directory(rev)
        dest.parent.mkdir(parents=True, exist_ok=True)
        issues = [] if issues is None else issues
        used = set()
        api_available = True
        order = list(SOURCES[1:])
        if preferred in order:
            order.remove(preferred)
            order.insert(0, preferred)
        with tempfile.TemporaryDirectory(dir=dest.parent, prefix="download-") as tmp:
            stage = Path(tmp)
            manifest = {}
            for tag in TAGS:
                group, name = tag.split("-", 1)
                path = "geo/%s/%s.srs" % (group, name)
                meta = None
                if api_available:
                    try:
                        meta = json.loads(get(API + "/contents/" + path + "?ref=" + rev, 5_000_000))
                        if meta.get("type") != "file" or meta.get("path") != path or not 0 < meta["size"] <= 3_000_000:
                            raise ValueError("上游规则清单不完整。")
                    except (OSError, KeyError, ValueError) as e:
                        api_available, meta = False, None
                        issues.append("GitHub 文件清单 · " + str(e)[:90])
                urls = {"github-raw": RAW + "/" + rev + "/" + path, "jsdelivr": CDN + rev + "/" + path}
                candidates = {}
                for source in order:
                    try:
                        if source == "github-api":
                            if not meta or meta.get("encoding") != "base64":
                                continue
                            data = base64.b64decode(meta["content"])
                        else:
                            data = get(urls[source], 3_000_000)
                        if not data.startswith(b"SRS"):
                            raise ValueError("文件类型不符。")
                        if meta:
                            if len(data) != meta["size"] or hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != meta["sha"]:
                                raise ValueError("Git blob 摘要不符。")
                            used.add(source)
                            break
                        # Without Git metadata require two operators to agree on the pinned bytes.
                        fingerprint = hashlib.sha256(data).digest()
                        if fingerprint in candidates:
                            used.update((source, candidates[fingerprint]))
                            break
                        candidates[fingerprint] = source
                    except (ValueError, OSError, KeyError) as e:
                        issues.append(source + " · " + str(e)[:90])
                else:
                    raise ValueError(tag + " 没有取得可验证的下载。 " + " / ".join(issues[-2:]))
                file = stage / (tag + ".srs")
                file.write_bytes(data)
                manifest[tag] = hashlib.sha256(data).hexdigest()
                for target, expected in PROBES[tag]:
                    if match_set(self.engine, file, target) != expected:
                        raise ValueError(tag + " 未通过样例 " + target)
            (stage / "sha256.json").write_bytes(encode(manifest))
            if dest.exists():
                if any(hashlib.sha256((dest / (tag + ".srs")).read_bytes()).hexdigest() != val for tag, val in manifest.items()):
                    raise ValueError("已有版本的本地规则摘要不匹配。")
            else:
                stage.rename(dest)
        return ", ".join(sorted(used))

    def prune_geo(self, geo):
        parent = self.data / "geo"
        if not parent.is_dir():
            return
        for folder in parent.iterdir():
            if (not re.fullmatch("[a-f0-9]{40}", folder.name) or folder.name in (geo["active"], geo["previous"])
                    or not folder.is_dir() or folder.is_junction() or folder.is_symlink()
                    or folder.stat().st_mtime > time.time() - 7 * 86400):
                continue
            files = list(folder.iterdir())
            allowed = {x + ".srs" for x in TAGS} | {"sha256.json"}
            if all(f.name in allowed and f.is_file() and not f.is_symlink() for f in files):
                try:
                    for f in files:
                        f.unlink()
                    folder.rmdir()
                except OSError:
                    pass

    def preview(self, query):
        target = hostname(query["target"])
        proc = str(query.get("process", "")).strip()
        supplied = [ipaddress.ip_address(v.strip()) for v in str(query.get("ips", "")).split(",") if v.strip()]
        if len(supplied) > 32:
            raise ValueError("最多可填 32 个解析地址。")
        try:
            ips, domain = [ipaddress.ip_address(target)], ""
        except ValueError:
            ips, domain = [], target
        policy, geo = self.policy(), self.geo()["active"]
        trace, cache = [], {}
        def result(route, reason):
            return {"outbound": route, "reason": reason, "steps": trace, "geo": geo, "policy": digest(policy)[:16]}
        for index, rule in enumerate(policy["rules"], 1):
            kinds = [k for k in MATCHERS if k in rule]
            if len(kinds) != 1 or set(rule) - {"action", "server", "outbound", *kinds}:
                return result("待实测", "第 %d 条含高级条件，由运行中的内核判断。" % index)
            kind = kinds[0]
            vals = rule[kind]
            matched = False
            for val in vals:
                if kind == "rule_set":
                    probes = [domain] if val.startswith("geosite") and domain else list(map(str, ips)) if val.startswith("geoip") else []
                    for probe in probes:
                        key = (val, probe)
                        if key not in cache:
                            cache[key] = match_set(self.engine, self.directory(geo) / (val + ".srs"), probe)
                        matched |= cache[key]
                elif kind == "ip_cidr":
                    matched |= any(ip in ipaddress.ip_network(val, strict=False) for ip in ips)
                elif kind in ("domain_regex", "process_path_regex"):
                    subject = domain if kind == "domain_regex" else proc
                    if subject:
                        # Go allows a nested flag at the start of a noncapturing group.
                        pattern = val.replace("(?i:(?i)", "(?i:")
                        try:
                            matched |= bool(re.search(pattern, subject))
                        except re.error:
                            return result("待实测", "第 %d 条使用只由内核解释的正则。" % index)
                elif kind == "process_name":
                    matched |= bool(proc and Path(proc).name.casefold() == val.casefold())
                elif domain:
                    item = val.rstrip(".").lower()
                    if kind == "domain":
                        matched |= domain == item
                    elif kind == "domain_suffix":
                        matched |= domain.endswith(item) if item.startswith(".") else (domain == item or domain.endswith("." + item))
                    elif kind == "domain_keyword":
                        matched |= item in domain
                if matched:
                    break
            if matched:
                trace.append("#%d  %s  %s" % (index, kind, val))
                if rule["action"] == "resolve":
                    if not supplied:
                        return result("待解析", "需要 via-node 的 A/AAAA 才能判断后续 IP 规则。")
                    ips = supplied
                else:
                    return result(rule.get("outbound", rule["action"]), "命中第 %d 条规则" % index)
        return result(policy["final"], "命中兜底规则")

_INBOUND_ORIGIN = re.compile(
    r"inbound/(?:mixed\[(apps)\]|tun\[(tun-in)\]): inbound "
    r"(connection|packet connection|DNS connection|DNS packet(?: connection)?) from (.*)"
)


def _tcp_source_port(inbound, endpoint):
    """Extract only a numeric port; never retain the peer's local IP or scope."""
    if len(endpoint) > 128:
        return 0
    address, _, number = endpoint.rpartition(":")
    if not re.fullmatch(r"[0-9]{1,5}", number):
        return 0
    port = int(number)
    if not 1 <= port <= 65535:
        return 0
    if inbound == "apps":  # Only a loopback SOCKS client is local proxy evidence.
        return port if address == "127.0.0.1" else 0
    try:
        if address.startswith("[") and address.endswith("]"):
            host, percent, zone = address[1:-1].partition("%")
            if percent and not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", zone):
                return 0
            ipaddress.IPv6Address(host)
        else:
            ipaddress.IPv4Address(address)
    except ValueError:
        return 0
    return port


_TRACE_LINE = re.compile(r"\[(\d+)\s+[^\]]+\]\s+(.+)")
_TRACE_DEST = re.compile(r"inbound/(?:mixed\[(apps)\]|tun\[(tun-in)\]): inbound (packet )?connection to (.+)$")
_TRACE_TARGET = re.compile(r"[\w.:%\[\]-]{1,300}")
_TRACE_MATCH = re.compile(r"\bmatch\[(\d+)\]")
_TRACE_OUT = re.compile(r"outbound/\w+\[(omhy|direct)\]: outbound (packet )?connection to ")
_TRACE_ERROR = re.compile(r"\b(error|failed|refused|timeout|unreachable)\b", re.I)


class Connections:
    """Track redacted routing evidence by sing-box connection ID, for the current session only."""
    def __init__(self):
        self.lock = threading.Lock()
        self.rows = {}
        self.origins = {}
        self.seq = 0
        self.offset = 1
        self.rules = []
        self.rule_labels = {}

    def configure(self, config, tun):
        with self.lock:
            self.rows.clear()
            self.origins.clear()
            self.seq += 1
            self.offset = 3 if tun else 1
            self.rules = config["route"]["rules"][self.offset:]
            self.rule_labels.clear()

    def _rule_label(self, i):
        # Only consulted under self.lock; labels are immutable for this generation.
        # A frequently matched rule may contain hundreds of domains. Do not join
        # that list again for every connection merely to display its first 100 chars.
        if i not in self.rule_labels:
            rule = self.rules[i]
            action = rule.get("action", "route")
            if action not in ("route", "reject"):
                self.rule_labels[i] = None
            else:
                field = next((k for k in MATCHERS if k in rule), "rule")
                label = "#%s  %s  %s" % (i + 1, field, ", ".join(rule.get(field, []))[:100])
                self.rule_labels[i] = (label, action == "reject")
        return self.rule_labels[i]

    def accept(self, line):
        found = _TRACE_LINE.search(line)
        if not found:
            return
        key, msg = found.groups()
        with self.lock:
            is_inbound = msg.startswith("inbound/")
            origin = _INBOUND_ORIGIN.fullmatch(msg) if is_inbound else None
            if origin:
                # A new flow may reuse an ID. A DNS flow may not emit a destination
                # at all, so later messages must not update the previous row.
                if self.rows.pop(key, None) is not None:
                    self.seq += 1
                previous = self.origins.pop(key, None)
                tag = origin[1] or origin[2]
                port = _tcp_source_port(tag, origin[4]) if origin[3] == "connection" else 0
                if port:
                    # Two unpaired origins with one ID are ambiguous. Never guess.
                    self.origins[key] = (tag, 0 if previous else port)
                    if len(self.origins) > 100:
                        self.origins.pop(next(iter(self.origins)))
                return
            row = self.rows.get(key)
            inbound = _TRACE_DEST.match(msg) if is_inbound else None
            if inbound:
                tag = inbound[1] or inbound[2]
                origin = self.origins.pop(key, None)
                dst = inbound[4].strip()
                if not _TRACE_TARGET.fullmatch(dst):
                    if self.rows.pop(key, None) is not None:
                        self.seq += 1
                    return
                row = self.rows[key] = {"id": key, "time": time.strftime("%H:%M:%S"), "seenMonoNs": time.monotonic_ns(),
                                         "inbound": tag, "network": "udp" if inbound[3] else "tcp",
                                         "target": dst, "process": "",
                                         "sourcePort": origin[1] if origin and origin[0] == tag and not inbound[3] else 0,
                                         "rule": "", "outbound": "", "result": "已接入"}
                while len(self.rows) > 45:
                    self.rows.pop(next(iter(self.rows)))
            elif row is None:
                return
            elif "found process" in msg:
                row["process"] = msg.split(": ")[-1].replace("\\", "/").rsplit("/", 1)[-1][:100]
            elif "match[" in msg and (matched := _TRACE_MATCH.search(msg)):
                i = int(matched[1]) - self.offset
                if 0 <= i < len(self.rules):
                    info = self._rule_label(i)
                    if info is None:
                        return  # A DNS resolution or sniff action does not choose the outbound.
                    row["rule"], rejected = info
                    if rejected:
                        row.update(outbound="reject", result="已拒绝")
            elif "outbound/" in msg and (matched := _TRACE_OUT.search(msg)):
                row.update(outbound=matched[1], result="已选出口")
                if not row["rule"]:
                    row["rule"] = "内核未报告可关联的规则编号"
            elif "ERROR" in line[:found.start()] or _TRACE_ERROR.search(msg):
                row["result"] = "连接出错"
            elif "connection closed" in msg.lower():
                if row["result"] == "已选出口":
                    row["result"] = "连接已结束"
            else:
                return
            self.seq += 1

    def snapshot(self, published=None):
        with self.lock:
            if self.seq == published:
                return self.seq, None
            return self.seq, [dict(r) for r in reversed(self.rows.values())]


# Files under ProgramData can be read by other local accounts. Only ciphertext
# ever reaches that directory. The installer owns and checks its ACL on upgrade.
# A unique filename also lets an exiting session clean up without deleting its successor.
TRACE_LIMIT = 256 * 1024
TUN_TRACE_NAME = re.compile(r"tun-connections-([0-9a-f]{32})\.dpapi(?:-[a-z0-9_]{1,32}\.tmp)?")


def tun_trace_path(sg, session):
    if not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{32}", session):
        raise ValueError("无效的 TUN 会话标识。")
    return sg.guard.SHARED / ("tun-connections-" + session + ".dpapi")


def cleanup_tun_traces(sg, session, *, previous=False):
    """Sweep old sessions only with the Guard lease; remove our own after release."""
    path = tun_trace_path(sg, session)
    pattern = "tun-connections-*" if previous else path.name + "*"
    with contextlib.suppress(OSError):
        for p in path.parent.glob(pattern):
            m = TUN_TRACE_NAME.fullmatch(p.name)
            if m and (m[1] != session if previous else m[1] == session):
                with contextlib.suppress(OSError):
                    p.unlink(missing_ok=True)


def publish_connections(sg, state, trace, published):
    seq, rows = trace.snapshot(published)
    if rows is None:
        return published
    payload = encode({"session": state["session"], "generation": state["generation"], "rows": rows})
    if state["mode"] == "tun":
        # CurrentUser DPAPI, not LocalMachine: a split-token administrator's
        # normal GUI can read its own elevated session without opening up the file.
        path = tun_trace_path(sg, state["session"])
        atomic(path, sg.dpapi(payload, encrypt=True), create_parent=False, temp_prefix=path.name + "-")
    else:
        # A proxy could also have been launched with elevated rights. Never
        # dereference a user-writable path while holding that token.
        scope = sg.guard.filtered_user_for_status() if sg.ctypes.windll.shell32.IsUserAnAdmin() else contextlib.nullcontext(True)
        with scope as ordinary:
            if not ordinary:
                raise PermissionError("不能以普通权限发布连接证据。")
            atomic(sg.PRIVATE / "connections.json", payload)
    return seq  # A vetoed/failed publication never acknowledges this sequence.


def diagnostic_state(sg):
    guard = sg.guard.status()
    if guard not in ("IDLE", "OFFLINE", "ACTIVE"):
        return {}
    tun = guard == "ACTIVE"
    # Guard ACTIVE is an authenticated service observation. The medium GUI
    # need not (and may not) open the elevated supervisor's event. For
    # ordinary proxy mode a leftover running status file alone is not live.
    if not tun:
        event = sg.active_event(write=False)
        if not event:
            return {}
        sg.K.CloseHandle(event)
    state = sg.read_state(tun=tun)
    if (isinstance(state, dict) and state.get("phase") == "running" and state.get("mode") == ("tun" if tun else "proxy")
            and all(isinstance(state.get(k), str) and re.fullmatch(r"[0-9a-f]{32}", state[k])
                    for k in ("session", "generation"))):
        return state
    return {}


def read_connections(sg, state):
    def empty(reason):
        return {"rows": [], "reason": reason}
    if not state:
        return empty("没有可读取的活动连接会话。")
    if state.get("traceStatus") == "write-error":
        return empty("当前会话未能写入连接证据，正在重试。")
    tun = state["mode"] == "tun"
    path = tun_trace_path(sg, state["session"]) if tun else sg.PRIVATE / "connections.json"
    try:
        with path.open("rb") as f:
            raw = f.read(TRACE_LIMIT + 1)
        if len(raw) > TRACE_LIMIT:
            raise ValueError()
        if tun:
            raw = sg.dpapi(raw)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list) or len(data["rows"]) > 45:
            raise ValueError()
        if not all(isinstance(r, dict) for r in data["rows"]):
            raise ValueError()
        if any(data.get(k) != state[k] for k in ("session", "generation")):
            return empty("尚无本次会话及当前节点的连接证据。")
        return {"session": data["session"], "generation": data["generation"], "rows": data["rows"],
                "reason": "" if data["rows"] else "已读取当前快照，内核尚无可展示的连接。"}
    except FileNotFoundError:
        return empty("尚未收到当前会话的连接证据快照。")
    except OSError:
        return empty("当前 Windows 账号无法读取或解密连接证据。" if tun else "当前 Windows 账号无法读取连接证据。")
    except (ValueError, RecursionError):
        return empty("连接证据格式无效或超出限制。")


def matched_probe(rows, host, port, started):
    # The OS-wide TUN and the local explicit proxy are distinct inbounds: this
    # test makes a SOCKS CONNECT, so only the latter is evidence for this request.
    dest = ("[" + host + "]" if ":" in host else host) + ":443"
    for row in rows:
        if (row.get("inbound") == "apps" and row.get("network") == "tcp"
                and type(row.get("seenMonoNs")) is int and row["seenMonoNs"] >= started
                and row.get("sourcePort") == port and str(row.get("target", "")).lower() == dest
                and row.get("outbound") in ("omhy", "direct", "reject")):
            return row


def profile(sg, tun=False):
    directory = (sg.guard.SHARED if tun else sg.PRIVATE) / "manager"
    return Profile(sg.policy_dir(tun), directory, sg.SING)


def nodes(sg):
    file = sg.PRIVATE / "nodes.dpapi"
    try:
        with file.open("rb") as f:
            encrypted = f.read(256_001)
    except FileNotFoundError:
        # A fresh profile has no vault. Do not mask corruption or DPAPI failures.
        return {"nodes": {}, "default": ""}, "uninitialized"
    if len(encrypted) > 256_000:
        raise ValueError("节点文件过大。")
    p = json.loads(sg.dpapi(encrypted))
    if not isinstance(p["nodes"], dict) or not p["nodes"] or p["default"] not in p["nodes"]:
        raise ValueError("节点文件无效。")
    return p, hashlib.sha256(encrypted).hexdigest()


def public_nodes(sg):
    data, revision = nodes(sg)
    return {"revision": revision, "default": data["default"], "items": [
        {"id": k, "server": v["server"], "port": v["port"], "sni": v["sni"]} for k, v in data["nodes"].items()]}


def preferences(sg, update=None):
    import winreg
    run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
    expected = '"' + str(sg.guard.INSTALLED / "SGFG-Desktop.exe") + '" tray --logon'
    def value(path, name, default):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                return winreg.QueryValueEx(key, name)[0]
        except FileNotFoundError:
            return default
    if update is not None:
        node = update["loginNode"]
        if node != "@last" and node_id(node) not in nodes(sg)[0]["nodes"]:
            raise ValueError("登录节点不存在。")
        enabled, connect = update["logon"], update["autoConnect"]
        if type(enabled) is not bool or type(connect) is not bool:
            raise ValueError("登录开关无效。")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as key:
            if enabled or connect:
                winreg.SetValueEx(key, "SGFG Desktop", 0, winreg.REG_SZ, expected)
            else:
                with contextlib.suppress(FileNotFoundError):
                    winreg.DeleteValue(key, "SGFG Desktop")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, sg.SWITCH_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "LoginNode", 0, winreg.REG_SZ, node)
            winreg.SetValueEx(key, "AutoConnect", 0, winreg.REG_SZ, "1" if connect else "0")
    return {"logon":value(run_key, "SGFG Desktop", "").lower() == expected.lower(),
            "autoConnect":value(sg.SWITCH_KEY, "AutoConnect", "1") == "1",
            "loginNode":value(sg.SWITCH_KEY, "LoginNode", "B"), "nextNode":value(sg.SWITCH_KEY, "NextNode", "B")}


def edit_node(sg, req, delete=False):
    key = node_id(req["id"])
    with lock(sg.PRIVATE / "manager" / "nodes.lock"):
        data, revision = nodes(sg)
        if revision != req.get("revision"):
            raise ValueError("节点已变更，请刷新后重试。")
        arr = data["nodes"]
        if delete:
            if key not in arr or key == data["default"] or len(arr) == 1:
                raise ValueError("请先选择其他默认节点。")
            state = sg.read_state(tun=sg.guard.status() == "ACTIVE")
            if state.get("phase") in ("starting", "running", "switching") and key in (state.get("node"), state.get("switch_target")):
                raise ValueError("请先切换或断开使用中的节点。")
            import winreg
            with contextlib.suppress(FileNotFoundError):
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sg.SWITCH_KEY) as reg:
                    for field in ("LoginNode", "NextNode"):
                        with contextlib.suppress(FileNotFoundError):
                            if winreg.QueryValueEx(reg, field)[0] == key:
                                raise ValueError("请先更改登录节点或手动首选节点。")
            del arr[key]
        else:
            if key not in arr and len(arr) >= 48:
                raise ValueError("最多可保存 48 个节点。")
            old = arr.get(key, {})
            port = int(req["port"])
            if not 1 <= port <= 65535:
                raise ValueError("端口应在 1 至 65535 之间。")
            val = {"server": hostname(req["server"]), "port": port, "sni": hostname(req["sni"] or req["server"])}
            for k in ("auth", "transportPassword"):
                val[k] = req.get(k) or old.get(k)
                if not isinstance(val[k], str) or not 1 <= len(val[k]) <= 2048:
                    raise ValueError("新节点需要认证密码和 Mariner 密码。")
            arr[key] = val
            if not data["default"] or req.get("default") is True:
                data["default"] = key
        atomic(sg.PRIVATE / "nodes.dpapi", sg.dpapi(encode(data), encrypt=True))
    result = public_nodes(sg)
    import winreg
    with contextlib.suppress(OSError):
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, sg.SWITCH_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "KnownNodes", 0, winreg.REG_SZ, ",".join(n["id"] for n in result["items"]))
    return result


def execute(sg, action, req):
    pr = profile(sg)
    if action == "summary":
        p = pr.policy()
        machine = profile(sg, True)
        return {"policy": p, "revision": digest(p), "geo": pr.geo(), "nodes": public_nodes(sg), "preferences":preferences(sg),
                "machinePolicy": digest(machine.policy())[:16], "machineGeo": machine.geo()["active"]}
    if action == "rules-save":
        return {"revision": pr.save_policy(req["revision"], req["policy"])}
    if action == "rules-undo":
        return {"revision": pr.save_policy(req["revision"], rollback=True)}
    if action in ("node-save", "node-delete"):
        return edit_node(sg, req, action == "node-delete")
    if action == "nodes":
        return public_nodes(sg)
    if action == "prefs-save":
        return preferences(sg, req)
    if action == "select-node":
        import io
        import winreg
        key = node_id(req["id"])
        sg.read_node(key)
        handle = sg.active_event(write=False)
        if handle:
            sg.K.CloseHandle(handle)
            with contextlib.redirect_stdout(io.StringIO()):
                sg.switch_node(key)
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, sg.SWITCH_KEY, 0, winreg.KEY_SET_VALUE) as reg:
            winreg.SetValueEx(reg, "NextNode", 0, winreg.REG_SZ, key)
        return {"node":key}
    if action == "diagnose":
        return (profile(sg, True) if req.get("tun") else pr).preview(req)
    if action == "test-route":
        return test_route(sg, hostname(req["target"]))
    if action == "flows":
        return read_connections(sg, diagnostic_state(sg))
    if action == "geo-settings":
        pr.geo_settings(req["auto"], req["hours"], req["source"])
        return pr.geo()
    if action in ("geo-now", "geo-tick"):
        route = "http://127.0.0.1:%d" % sg.FRONT if sg.guard.status() == "ACTIVE" else None
        return pr.update_geo(action == "geo-now", route)
    if action == "geo-undo":
        return pr.rollback_geo()
    if action == "node-test":
        from node_health import probe
        return probe(sg, node_id(req["id"]))
    raise ValueError("未知的管理操作。")


def test_route(sg, host):
    import ssl
    from node_health import take, address, socks_failure
    state = diagnostic_state(sg)
    if not state:
        raise ValueError("请先连接 SGFG，并等待当前会话就绪。")
    started = time.monotonic_ns()
    port = 0
    try:
        with socket.create_connection(("127.0.0.1", sg.FRONT), timeout=8) as sock:
            port = sock.getsockname()[1]
            sock.sendall(b"\x05\x01\x00")
            if take(sock, 2) != b"\x05\x00":
                raise OSError("SOCKS 协商失败")
            sock.sendall(b"\x05\x01\x00" + address(host) + b"\x01\xbb")
            ver, rc, _, at = take(sock, 4)
            if ver != 5 or rc:
                raise socks_failure(ver, rc)
            size = 4 if at == 1 else 16 if at == 4 else take(sock, 1)[0] if at == 3 else 0
            if not size:
                raise OSError("SOCKS 响应地址无效。")
            take(sock, size + 2)
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                authority = "[" + host + "]" if ":" in host else host
                tls.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % authority).encode())
                with tls.makefile("rb") as f:
                    header = f.readline(400).decode("ascii", "replace").split()
                if len(header) < 2 or not header[0].startswith("HTTP/") or not header[1].isdigit():
                    raise OSError("没有收到有效 HTTP 状态。")
                result = tls.version() + " · HTTP " + header[1]
    except OSError as e:
        result = "连接失败 · " + str(e)[:140]
    end = time.monotonic() + 3
    reason = "未连到本地 SOCKS 入口。"
    while port and time.monotonic() < end:
        latest = sg.read_state(tun=state["mode"] == "tun")
        if not isinstance(latest, dict) or latest.get("phase") != "running" or any(
                latest.get(k) != state[k] for k in ("session", "generation", "mode")):
            reason = "探测期间会话或节点已改变，未归属到任何出口。"
            break
        data = read_connections(sg, latest)
        found = matched_probe(data["rows"], host, port, started)
        if found:
            # The request may have overlapped a node switch, stop, or core restart.
            current = diagnostic_state(sg)
            if any(current.get(k) != state[k] for k in ("session", "generation", "mode")):
                reason = "探测期间会话或节点已改变，未归属到任何出口。"
                break
            return {"result": result, "outbound": found["outbound"], "reason": found.get("rule", ""), "id": found.get("id", "")}
        reason = data["reason"] or "已收到内核快照，但没有与本次 SOCKS 请求匹配的出口记录。"
        time.sleep(.15)
    return {"result": result, "outbound": "尚无内核证据", "reason": reason, "id": ""}


def sync_protected(sg):
    if sg.ROOT != sg.guard.INSTALLED or not sg.ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("同步受保护策略需要通过已安装的管理程序授权。")
    with sg.guard.filtered_user_for_status() as ordinary:
        if not ordinary:
            raise RuntimeError("无法读取当前用户的普通权限策略。")
        # This token reads data only. The elevated core always uses its installed base.
        import winreg
        directory = sg.ROOT
        with contextlib.suppress(OSError):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sg.SWITCH_KEY) as key:
                candidate = Path(winreg.QueryValueEx(key, "ProfileDirectory")[0])
                if candidate.is_absolute() and (candidate / "sing-box.json").is_file():
                    directory = candidate
        user = Profile(directory, sg.PRIVATE / "manager", sg.SING)
        p, g = user.policy(), user.geo()
    machine = profile(sg, True)
    machine.save_policy(digest(machine.policy()), p)
    machine.geo_settings(g["auto"], g["hours"], g["source"])
    if g["active"] != BASE:
        # Never pass a user-writable binary rule-set to an elevated sing-box process.
        machine.update_geo(True, "http://127.0.0.1:%d" % sg.FRONT if sg.guard.status() == "ACTIVE" else None)
    return {"policy": digest(p)[:16], "geo": machine.geo()["active"]}
