"""Synthetic regression tests: no live node, DNS, external network or UAC changes."""
from contextlib import nullcontext
import importlib.util
import io
import os
from pathlib import Path
import ssl
import subprocess  # Import platform bindings before temporarily stubbing msvcrt on Unix.
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

import node_health

spec = importlib.util.spec_from_file_location("sgfg_diag_management", Path(__file__).with_name("management.py"))
mg = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {} if os.name == "nt" else {"msvcrt": NS()}):
    spec.loader.exec_module(mg)

SESSION, GENERATION = "1" * 32, "2" * 32


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root, self.private = self.base / "installed-guard", self.base / "user"
        self.root.mkdir()
        self.owner = b'test-user-a'
        self.elevated = Mock(return_value=True)
        self.token = Mock(return_value=nullcontext(False))
        self.guard_state = "ACTIVE"
        self.state = {"phase": "running", "mode": "tun", "session": SESSION, "generation": GENERATION}
        self.sg = NS(PRIVATE=self.private, dpapi=self.user_envelope, FRONT=17888,
                     guard=NS(SHARED=self.root, status=lambda: self.guard_state, filtered_user_for_status=self.token),
                     active_event=Mock(return_value=42), K=NS(CloseHandle=Mock()),
                     read_state=lambda tun: self.state,
                     ctypes=NS(windll=NS(shell32=NS(IsUserAnAdmin=self.elevated))))
        self.trace = mg.Connections()
        self.trace.configure({"route": {"rules": [{}, {}, {}, {"process_name": ["app.exe"], "outbound": "omhy", "action": "route"}],
                                        "final": "omhy"}}, True)

    def user_envelope(self, data, encrypt=False):
        # Test double only; Windows-only test below exercises actual CurrentUser DPAPI.
        header = b"mock:" + self.owner + b":"
        if not encrypt:
            if not data.startswith(header):
                raise OSError("wrong test user")
            data = data[len(header):]
        return (header if encrypt else b"") + bytes(0x7f ^ c for c in data)

    def collect(self, ident="61", target="app.example:443", port=49152, inbound="apps"):
        log = lambda s: self.trace.accept("INFO[0049] [%s 1ms] %s" % (ident, s))
        if inbound == "apps":
            log("inbound/mixed[apps]: inbound connection from 127.0.0.1:%d" % port)
            log("inbound/mixed[apps]: inbound connection to " + target)
        else:
            log("inbound/tun[tun-in]: inbound connection to " + target)
        log("router: match[3] process_name=app.exe => route(omhy)")
        log("outbound/socks[omhy]: outbound connection to " + target)

    def test_tun_stores_only_user_envelope_under_protected_root_and_reuses_sequence(self):
        self.collect()
        seq = mg.publish_connections(self.sg, self.state, self.trace, -1)
        path = mg.tun_trace_path(self.sg, SESSION)
        raw = path.read_bytes()
        self.assertNotIn(b"app.example", raw)
        self.assertFalse(self.private.exists())
        self.token.assert_not_called()
        self.assertEqual(mg.read_connections(self.sg, self.state)["rows"][0]["outbound"], "omhy")
        with patch.object(mg, "atomic", side_effect=AssertionError):
            self.assertEqual(mg.publish_connections(self.sg, self.state, self.trace, seq), seq)
        self.owner = b"another-test-user"
        denied = mg.read_connections(self.sg, self.state)
        self.assertEqual(denied["rows"], [])
        self.assertIn("解密", denied["reason"])

    def test_crypto_or_write_failure_does_not_fall_back_or_ack(self):
        self.collect()
        with patch.object(self.sg, "dpapi", side_effect=OSError("crypto unavailable")):
            with self.assertRaises(OSError):
                mg.publish_connections(self.sg, self.state, self.trace, -1)
        self.assertFalse(self.private.exists())
        self.assertEqual(list(self.root.iterdir()), [])
        with patch.object(mg, "atomic", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                mg.publish_connections(self.sg, self.state, self.trace, -1)
        self.assertEqual(mg.publish_connections(self.sg, self.state, self.trace, -1), self.trace.snapshot()[0])
        self.assertIn("重试", mg.read_connections(self.sg, dict(self.state, traceStatus="write-error"))["reason"])

    def test_missing_machine_dir_is_not_created(self):
        self.root.rmdir()
        with self.assertRaises(FileNotFoundError):
            mg.publish_connections(self.sg, self.state, self.trace, -1)
        self.assertFalse(self.root.exists())

    def test_proxy_requires_filtered_token_if_elevated(self):
        self.state.update(mode="proxy")
        self.collect()
        with self.assertRaises(PermissionError):
            mg.publish_connections(self.sg, self.state, self.trace, -1)
        self.assertFalse(self.private.exists())
        self.elevated.return_value = False
        mg.publish_connections(self.sg, self.state, self.trace, -1)
        self.assertTrue((self.private / "connections.json").is_file())
        self.assertEqual(len(mg.read_connections(self.sg, self.state)["rows"]), 1)

    def test_scoping_limits_cleanup_and_corruption(self):
        session2 = "f" * 32
        self.collect()
        mg.publish_connections(self.sg, self.state, self.trace, -1)
        mismatched = mg.read_connections(self.sg, dict(self.state, generation="0" * 32))
        self.assertEqual(mismatched["rows"], [])
        self.assertIn("本次会话", mismatched["reason"])
        self.assertEqual(mg.read_connections(self.sg, dict(self.state, session=session2))["rows"], [])
        old = mg.tun_trace_path(self.sg, session2)
        old.write_bytes(b"previous")
        pending = self.root / (old.name + "-abc12345.tmp")
        pending.touch()
        other_owner = self.root / ".sgfg-unrelated.tmp"
        other_owner.touch()
        unrelated = self.root / "tun-connections-unrelated.dpapi"
        unrelated.touch()
        mg.cleanup_tun_traces(self.sg, SESSION, previous=True)
        path = mg.tun_trace_path(self.sg, SESSION)
        self.assertTrue(path.is_file())
        self.assertFalse(old.exists())
        self.assertFalse(pending.exists())
        self.assertTrue(other_owner.exists())
        self.assertTrue(unrelated.exists())
        path.write_bytes(b"x" * (mg.TRACE_LIMIT + 1))
        with patch.object(self.sg, "dpapi", side_effect=AssertionError):
            self.assertEqual(mg.read_connections(self.sg, self.state)["rows"], [])
        path.write_bytes(self.user_envelope(b"[]", True))
        self.assertIn("格式", mg.read_connections(self.sg, self.state)["reason"])
        mg.cleanup_tun_traces(self.sg, SESSION)
        self.assertFalse(path.exists())
        self.assertTrue(unrelated.exists())
        with self.assertRaises(ValueError):
            mg.tun_trace_path(self.sg, "../user-controlled")

    def test_probe_matches_exact_target_port_inbound_time_and_outbound(self):
        self.collect(ident="81", target="[2001:db8::1]:443")
        self.collect(ident="82", target="[2001:db8::1]:443", inbound="tun-in")
        rows = self.trace.snapshot()[1]
        good = mg.matched_probe(rows, "2001:db8::1", 49152, 0)
        self.assertEqual(good["id"], "81")
        self.assertIn("#1", good["rule"])
        self.assertIsNone(mg.matched_probe(rows, "other.example", 49152, 0))
        self.assertIsNone(mg.matched_probe(rows, "2001:db8::1", 5, 0))
        self.assertIsNone(mg.matched_probe(rows, "2001:db8::1", 49152, good["seenMonoNs"]+1))
        for change in (dict(inbound="tun-in"), dict(network="udp"), dict(outbound=""), dict(seenMonoNs="old")):
            self.assertIsNone(mg.matched_probe([dict(good, **change)], "2001:db8::1", 49152, 0))

    def test_only_active_live_matching_mode_is_usable(self):
        self.sg.active_event.side_effect = PermissionError("no access to elevated Local event")
        self.assertEqual(mg.diagnostic_state(self.sg), self.state)
        self.sg.active_event.assert_not_called()
        self.sg.active_event.side_effect = None
        for self.guard_state in ("LOCKED", "ARMING", "STOPPING", "UNAVAILABLE", "OFFLINE", "IDLE"):
            self.assertEqual(mg.diagnostic_state(self.sg), {})
        self.state["mode"] = "proxy"
        self.assertEqual(mg.diagnostic_state(self.sg), self.state)
        self.sg.K.CloseHandle.assert_called_with(42)
        self.sg.active_event.return_value = None
        self.assertEqual(mg.diagnostic_state(self.sg), {})

    def test_resolver_or_absent_rule_index_is_not_evidence_of_final_rule(self):
        self.trace.configure({"route": {"rules": [{}, {}, {}, {"domain_regex":[".*"],"action":"resolve"}], "final":"omhy"}}, True)
        self.collect()
        self.assertEqual(self.trace.snapshot()[1][0]["rule"], "内核未报告可关联的规则编号")

    def mock_probe(self, current, *, snapshot=None):
        sock = Mock()
        sock.getsockname.return_value = ("127.0.0.1", 49152)
        tls = Mock()
        tls.makefile.return_value = io.BytesIO(b"HTTP/1.1 200 OK\r\n")
        tls.version.return_value = "TLSv1.3"
        ctx = NS(wrap_socket=lambda *args, **kwargs: nullcontext(tls))
        with (patch.object(mg.socket, "create_connection", return_value=nullcontext(sock)),
              patch.object(node_health, "take", side_effect=[bytes([5,0]), bytes([5,0,0,1]), bytes(6)]),
              patch.object(ssl, "create_default_context", return_value=ctx),
              patch.object(mg, "diagnostic_state", side_effect=[self.state, current]),
              patch.object(self.sg, "read_state", return_value=self.state),
              patch.object(mg, "read_connections", return_value=snapshot or {"rows":[],"reason":"尚未收到快照。"}),
              patch.object(mg.time, "monotonic", side_effect=[0,1,4]),
              patch.object(mg.time, "sleep", return_value=None)):
            return mg.test_route(self.sg, "app.example")

    def test_tls_success_without_evidence_not_mislabeled_as_outbound(self):
        result = self.mock_probe(self.state)
        self.assertIn("HTTP 200", result["result"])
        self.assertEqual(result["outbound"], "尚无内核证据")
        self.assertIn("快照", result["reason"])

    def test_switch_during_https_probe_cannot_claim_previous_outbound(self):
        self.collect()
        row = dict(self.trace.snapshot()[1][0], seenMonoNs=mg.time.monotonic_ns()+60*10**9)
        data = {"rows":[row], "reason":""}
        self.assertEqual(self.mock_probe(self.state, snapshot=data)["outbound"], "omhy")
        changed = dict(self.state, generation="a"*32)
        result = self.mock_probe(changed, snapshot=data)
        self.assertEqual(result["outbound"], "尚无内核证据")
        self.assertIn("改变", result["reason"])

    def test_ipv6_is_socks5_atyp4_and_rep4_means_unreachable(self):
        self.assertEqual(len(node_health.address("2001:db8::1")), 17)
        self.assertEqual(node_health.address("2001:db8::1")[0], 4)
        self.assertIn("目标主机不可达", str(node_health.socks_failure(5, 4)))
        self.assertNotIn("主机不可达", str(node_health.socks_failure(4, 4)))

    @unittest.skipUnless(os.name == "nt", "requires native Windows CurrentUser DPAPI")
    def test_native_dpapi_roundtrip_on_this_windows_account(self):
        import sgfg
        self.sg.dpapi = sgfg.dpapi
        self.collect()
        mg.publish_connections(self.sg, self.state, self.trace, -1)
        self.assertNotIn(b"app.example", mg.tun_trace_path(self.sg, SESSION).read_bytes())
        self.assertEqual(mg.read_connections(self.sg, self.state)["rows"][0]["id"], "61")


if __name__ == "__main__":
    unittest.main()
