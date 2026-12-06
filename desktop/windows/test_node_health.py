"""Exercise the actual 'manage node-test' JSON boundary with synthetic nodes.

Only Windows/DPAPI, local processes, clocks and network I/O are replaced.
The management dispatcher, policy loading, configuration generator, log parser
and isolated diagnostic implementation are the production code.
"""
import contextlib
import ctypes
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import MagicMock, Mock, patch

import node_health as health
from test_tun_dns_policy import NODE, UPLINK, base_config, load_module


class NodeHealthTests(unittest.TestCase):
    def setUp(self):
        self.stack = stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.guard = NS(APPDATA_LOCAL=self.root, PROGRAMS=self.root, INSTALLED=self.root / "installed",
                        SHARED=self.root / "machine", status=Mock(return_value="IDLE"))
        with patch.dict(sys.modules, {"msvcrt": sys.modules.get("msvcrt", NS())}):
            management = load_module("node_health_test_management", "management.py")
        self.win = Mock()
        self.win.FILE_FLAG_FIRST_PIPE_INSTANCE = 1
        self.win.FILE_FLAG_OVERLAPPED = 2
        with patch.dict(sys.modules, {"guard_client": self.guard, "_winapi": self.win,
                                      "winreg": NS(), "management": management}), \
                patch.object(ctypes, "WinDLL", Mock(return_value=Mock()), create=True):
            self.sg = sg = load_module("node_health_test_supervisor", "sgfg.py")
        stack.enter_context(patch.dict(sys.modules, {sg.__name__: sg}))
        sg.ROOT, sg.PRIVATE, sg.OMHY = self.root, self.root / "user", self.root / "fixture-core"
        sg.OMHY.write_bytes(b"not an executable")
        sg.OMHY_SHA = hashlib.sha256(sg.OMHY.read_bytes()).hexdigest()
        sg.read_node = Mock(return_value=("A", NODE))
        sg.windows_network = Mock(return_value=UPLINK)
        sg.check_config, sg.child_job, sg.send_config_pipe = Mock(), Mock(), Mock()
        self.sing, self.core = Mock(_handle=21), Mock(_handle=22)
        self.sing.poll.return_value = self.core.poll.return_value = None
        self.core.stderr = io.BytesIO(b'{"msg":"connected to server"}\n')
        self.launch = stack.enter_context(patch.object(subprocess, "Popen", side_effect=[self.sing, self.core]))
        stack.enter_context(patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True))
        # Use deterministic ephemeral-port stand-ins, never bind a real socket.
        self.sock = stack.enter_context(patch.object(health.socket, "socket", return_value=MagicMock()))
        self.sock.return_value.__enter__.return_value.getsockname.side_effect = [
            ("127.0.0.1", 30101), ("127.0.0.1", 30102)]
        self.https = stack.enter_context(patch.object(health, "https", return_value="HTTP 200"))
        self.udp = stack.enter_context(patch.object(health, "udp", return_value="收到匹配的 DNS 应答"))
        # Deliver the real log line before the wait loop without wall-clock races.
        stack.enter_context(patch.object(health, "threading", NS(
            Event=threading.Event, Thread=lambda *, target, args, daemon: NS(start=lambda: target(*args)))))
        stack.enter_context(patch.object(health, "time", NS(monotonic=Mock(side_effect=[10, 30.1]))))

    def invoke(self, cfg=None):
        (self.root / "sing-box.json").write_text(json.dumps(cfg if cfg is not None else base_config()), encoding="utf-8")
        out = io.StringIO()
        with patch.object(sys, "stdin", NS(buffer=io.BytesIO(b'{"id":"A"}'))), \
                patch.object(sys, "argv", ["sgfg.py", "manage", "node-test"]), contextlib.redirect_stdout(out):
            self.assertEqual(self.sg.main(), 0)
        return json.loads(out.getvalue())

    def test_reordered_dns_projects_only_the_selected_node_wire(self):
        cfg = base_config()
        dns = cfg["dns"]
        dns["servers"].reverse()
        dns.update(strategy="prefer_ipv4", rules=[{"domain_suffix": ["example.invalid"], "server": "via-node"}])
        cfg["certificate"] = {"store": "system"}
        cfg["services"] = [{"type": "irrelevant-app-service"}]  # not part of the private diagnostic
        self.assertRegex(self.invoke(cfg)["handshake"], r"^\d+ ms$")
        check, = self.sg.check_config.call_args.args
        self.assertEqual(self.sing.stdin.write.call_args.args, (check,))
        checked = json.loads(check)
        self.assertEqual(checked["dns"], {"strategy": "prefer_ipv4", "servers": [
            {"type": "udp", "tag": "bootstrap", "server": UPLINK["dns"], "bind_interface": UPLINK["name"]}],
            "final": "bootstrap"})
        self.assertEqual([(i["tag"], i["listen"], i["listen_port"]) for i in checked["inbounds"]],
                         [("node-wire", "127.0.0.1", 30102)])
        self.assertEqual([o["tag"] for o in checked["outbounds"]], ["node-physical"])
        rule, = checked["route"]["rules"]
        self.assertEqual((rule["inbound"], rule["override_address"], rule["override_port"], checked["route"]["final"]),
                         (["node-wire"], NODE["server"], NODE["port"], "node-physical"))
        self.assertNotIn("services", checked)
        self.assertEqual(checked["certificate"], cfg["certificate"])
        self.assertEqual(json.loads((self.root / "sing-box.json").read_text(encoding="utf-8")), cfg)

    def test_bad_bootstrap_fails_closed_without_disclosing_config_or_launching(self):
        for kind in ("absent", "duplicate", "empty", "wrong-list-type", "absent-dns"):
            with self.subTest(kind=kind):
                cfg = base_config()
                base, other = cfg["dns"]["servers"]
                cfg["dns"]["servers"] = {"absent": [other], "duplicate": [base, other, dict(base)],
                                         "empty": [], "wrong-list-type": {"0": base}}.get(kind, [])
                if kind == "absent-dns":
                    del cfg["dns"]
                with self.assertRaisesRegex(ValueError, "bootstrap") as caught:
                    self.invoke(cfg)
                self.assertNotIn(NODE["server"], str(caught.exception))
                self.assertNotIn(UPLINK["dns"], str(caught.exception))
                self.sg.check_config.assert_not_called()
                self.sg.child_job.assert_not_called()
                self.launch.assert_not_called()

    def test_cannot_substitute_an_unrelated_outbound_or_resolver(self):
        for bootstrap_change, wire_change in (
                ({"detour": "omhy"}, {}), ({"domain_resolver": "via-node"}, {}),
                ({}, {"type": "socks"}), ({}, {"detour": "omhy"}),
                ({}, {"domain_resolver": {"server": "via-node"}})):
            with self.subTest(bootstrap=bootstrap_change, wire=wire_change):
                cfg = base_config()
                cfg["dns"]["servers"][0].update(bootstrap_change)
                cfg["outbounds"][-1].update(wire_change)
                # Config generation uses two temporary loopback ports per attempt.
                self.sock.return_value.__enter__.return_value.getsockname.side_effect = [
                    ("127.0.0.1", 30101), ("127.0.0.1", 30102)]
                with self.assertRaisesRegex(ValueError, "独立"):
                    self.invoke(cfg)
                self.sg.child_job.assert_not_called()
                self.launch.assert_not_called()

    def test_guard_blocks_before_node_or_network_access(self):
        for state in ("ACTIVE", "ARMING", "LOCKED", "STOPPING", "UNAVAILABLE", "UNKNOWN"):
            with self.subTest(state=state):
                self.guard.status.return_value = state
                with self.assertRaisesRegex(RuntimeError, "空闲"):
                    self.invoke()
        self.sg.read_node.assert_not_called()
        self.sg.windows_network.assert_not_called()
        self.launch.assert_not_called()

    def test_handshake_is_not_a_successful_data_probe(self):
        # Example A-like outcomes are synthetic, not a diagnosis of any node.
        self.https.side_effect = OSError("目标主机不可达")
        self.udp.side_effect = TimeoutError("timed out")
        report = self.invoke()
        self.assertRegex(report["handshake"], r"^\d+ ms$")
        for field in ("https", "udp", "ipv6"):
            self.assertTrue(report[field].startswith("失败"))
        self.assertEqual(self.https.call_count, 2)
        self.assertEqual(self.udp.call_count, 1)
        self.sg.K.CloseHandle.assert_called_with(self.sg.child_job.return_value)
        self.sing.wait.assert_called_once()
        self.core.wait.assert_called_once()

    def assert_no_handshake(self, expected):
        self.core.stderr = io.BytesIO(b"")
        report = self.invoke()
        self.assertIn(expected, report["handshake"])
        self.assertNotIn("认证失败", report["handshake"])
        self.assertEqual([report[key] for key in ("https", "udp", "ipv6")], ["未测试"] * 3)
        self.https.assert_not_called()
        self.udp.assert_not_called()

    def test_router_exit_does_not_imply_authentication_failure(self):
        self.sing.poll.return_value = 1
        self.assert_no_handshake("路由进程已退出")

    def test_core_exit_does_not_imply_authentication_failure(self):
        self.core.poll.return_value = 1
        self.assert_no_handshake("OMHY 进程已退出")

    def test_no_handshake_by_deadline_does_not_imply_authentication_failure(self):
        self.assert_no_handshake("等待超时")


if __name__ == "__main__":
    unittest.main()
