import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "bootstrap_omhy.py"
spec = importlib.util.spec_from_file_location("bootstrap_omhy", SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def archive(file, records):
    with tarfile.open(file, "w:gz") as out:
        for name, data, kind in records:
            info = tarfile.TarInfo(module.PREFIX + "/" + name)
            info.type, info.size = kind, len(data)
            out.addfile(info, io.BytesIO(data))


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tar = self.root / "source.tar.gz"
        self.dest = self.root / "cache" / "omhy"
        raw = b"example bytes\n"
        manifest = hashlib.sha256(hashlib.sha256(raw).hexdigest().encode() + b"  core/example\n").hexdigest()
        for k, v in (("FILE_COUNT", 1), ("MANIFEST", manifest)):
            patcher = patch.object(module, k, v)
            patcher.start()
            self.addCleanup(patcher.stop)
        archive(self.tar, [("core/example", raw, tarfile.REGTYPE)])

    def test_offline_verify_and_tamper(self):
        with patch.object(module, "urlopen", side_effect=AssertionError("network")):
            module.prepare(self.dest, self.tar)
            module.prepare(self.dest, verify_only=True)
            p = self.dest / "core" / "example"
            p.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                module.prepare(self.dest, self.tar)
            self.assertEqual(p.read_bytes(), b"changed")  # no overwrite

    def test_wrong_content_never_published(self):
        archive(self.tar, [("core/example", b"incorrect", tarfile.REGTYPE)])
        with self.assertRaises(ValueError):
            module.prepare(self.dest, self.tar)
        self.assertFalse(self.dest.exists())

    def test_unsafe_or_duplicate_entries_rejected_before_write(self):
        for name, kind in (("core/../../escape", tarfile.REGTYPE), ("core/NUL.go", tarfile.REGTYPE),
                           ("core/a:b", tarfile.REGTYPE), ("core/SYM", tarfile.SYMTYPE),
                           ("core/example", tarfile.REGTYPE)):
            with self.subTest(name=name):
                archive(self.tar, [("core/example", b"example bytes\n", tarfile.REGTYPE), (name, b"", kind)])
                with self.assertRaises(ValueError):
                    module.prepare(self.dest, self.tar)
                self.assertFalse(self.dest.exists())
                self.assertFalse((self.root / "escape").exists())


if __name__ == "__main__":
    unittest.main()
