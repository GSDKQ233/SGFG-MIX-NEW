"""Tests for bootstrapping the desktop node store without real node credentials."""
import importlib.util
from pathlib import Path
import subprocess  # Load platform-specific support before providing import stubs.
import sys
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch
from types import SimpleNamespace


def load_management():
    spec = importlib.util.spec_from_file_location("sgfg_management_test", Path(__file__).with_name("management.py"))
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"msvcrt": sys.modules.get("msvcrt", SimpleNamespace())}):
        spec.loader.exec_module(module)
    return module


mg = load_management()


class NodeStoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.s = SimpleNamespace(PRIVATE=self.dir, dpapi=self.dpapi, SWITCH_KEY="TEST")
        self.req = dict(id="B", port=443, server="node.example", sni="", auth="fixture", transportPassword="fixture", default=False)
        self.winreg = SimpleNamespace(HKEY_CURRENT_USER=1, KEY_SET_VALUE=2, REG_SZ=3,
                                     CreateKeyEx=lambda *_: nullcontext(), SetValueEx=lambda *_: None)

    @staticmethod
    def dpapi(data, encrypt=False):
        if encrypt:
            return b"fixture-envelope:" + data
        if not data.startswith(b"fixture-envelope:"):
            raise OSError("DPAPI verification failed")
        return data[len(b"fixture-envelope:"):]

    def edit(self, revision, delete=False):
        with patch.object(mg, "lock", lambda _: nullcontext()), patch.dict(sys.modules, {"winreg": self.winreg}):
            return mg.edit_node(self.s, dict(self.req, revision=revision), delete)

    def test_missing_is_empty_but_not_written_by_read(self):
        self.assertEqual(mg.public_nodes(self.s), {"revision": "uninitialized", "default": "", "items": []})
        self.assertFalse((self.dir / "nodes.dpapi").exists())

    def test_first_commit_is_encrypted_default_without_explicit_flag(self):
        result = self.edit("uninitialized")
        self.assertEqual(result["default"], "B")
        self.assertEqual(result["items"], [dict(id="B", server="node.example", port=443, sni="node.example")])
        self.assertTrue((self.dir / "nodes.dpapi").read_bytes().startswith(b"fixture-envelope:"))
        self.assertEqual(mg.public_nodes(self.s), result)
        with self.assertRaisesRegex(ValueError, "已变更"):
            self.edit("uninitialized")

    def test_invalid_first_node_does_not_initialize(self):
        self.req["auth"] = ""
        with self.assertRaisesRegex(ValueError, "需要认证密码"):
            self.edit("uninitialized")
        self.assertFalse((self.dir / "nodes.dpapi").exists())

    def test_missing_store_cannot_delete_and_is_not_created(self):
        with self.assertRaises(ValueError):
            self.edit("uninitialized", delete=True)
        self.assertFalse((self.dir / "nodes.dpapi").exists())

    def test_corrupt_store_is_not_overwritten(self):
        path = self.dir / "nodes.dpapi"
        path.write_bytes(b"corrupt")
        with self.assertRaisesRegex(OSError, "DPAPI verification failed"):
            self.edit("uninitialized")
        self.assertEqual(path.read_bytes(), b"corrupt")


if __name__ == "__main__":
    unittest.main()
