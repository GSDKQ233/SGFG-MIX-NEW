"""Supervisor policy-revision cache: never trust timestamps or reuse failed validation."""
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

from test_route_evidence import mg


class PolicyPollTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path = Path(t.name)
        self.p = mg.Profile(self.path, self.path, self.path)
        self.a = {"rules": [], "final": "omhy"}
        self.b = {"rules": [], "final": "direct"}
        (self.path / "sing-box.json").write_bytes(mg.encode({"route": self.b}))

    def test_rereads_same_size_same_timestamp_replacement_and_rejects_invalid(self):
        def item(value):
            return {"current": {"rules": [{"domain": [value], "action": "route", "outbound": "omhy"}], "final": "omhy"}}
        record, other = item("aaa.example"), item("bbb.example")
        stamp = 1000000000000000000
        def same_stamp(data):
            self.p.policy_file.write_bytes(data)
            os.utime(self.p.policy_file, ns=(stamp, stamp))
        same_stamp(mg.encode(record))
        with patch.object(mg, "verify_policy", wraps=mg.verify_policy) as verify:
            x = self.p.poll_policy_revision()
            self.assertEqual(x, mg.digest(record["current"])[:16])
            self.assertEqual(self.p.poll_policy_revision(), x)
            self.assertEqual(verify.call_count, 1)
            same_stamp(mg.encode(other))
            self.assertNotEqual(x, self.p.poll_policy_revision())
            self.assertEqual(verify.call_count, 2)
            same_stamp(mg.encode({"current": {"rules": [], "final": "invalid"}}))
            for _ in range(2):
                with self.assertRaises(ValueError):
                    self.p.poll_policy_revision()
            self.assertEqual(verify.call_count, 4)
            same_stamp(b"{bad json")
            with self.assertRaises(ValueError):
                self.p.poll_policy_revision()
            same_stamp(b"x" * 2_000_001)
            with self.assertRaisesRegex(ValueError, "超过"):
                self.p.poll_policy_revision()

    def test_absent_and_no_current_observe_changed_base_and_backups(self):
        for fallback in (None, b'{"previous":{}}'):
            if fallback is None:
                self.p.policy_file.unlink(missing_ok=True)
            else:
                self.p.policy_file.write_bytes(fallback)
            for base in (self.a, self.b):
                (self.path / "sing-box.json").write_bytes(mg.encode({"route": base}))
                self.assertEqual(self.p.poll_policy_revision(), mg.digest(base)[:16])
        self.p.policy_file.write_bytes(mg.encode({"current": self.a, "previous": self.b}))
        self.assertEqual(self.p.poll_policy_revision(), mg.digest(self.a)[:16])
        self.assertEqual(self.p.poll_policy_revision(), mg.digest(self.p.policy())[:16])
        self.p.policy_file.unlink()
        self.assertEqual(self.p.poll_policy_revision(), mg.digest(self.b)[:16])

    def test_failed_or_oversize_default_is_not_hidden_by_old_custom(self):
        self.p.policy_file.write_bytes(mg.encode({"current": self.a}))
        self.p.poll_policy_revision()
        self.p.policy_file.unlink()
        base = self.path / "sing-box.json"
        for raw in (b"{", b"x" * 2_000_001):
            base.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.p.poll_policy_revision()
