"""Offline Windows installer regression: run with python -m unittest test_setup_gui_readiness.

On Windows this uses the Framework64 compiler and also exercises a real mapped
image in a temporary folder. With Mono installed, non-Windows hosts can check
the managed logic; that is not a Windows GUI/UAC/SCM acceptance test.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SRC = HERE / "desktop-src"
SOURCES = ["Wfp.cs", "GuardService.cs", "TrayStyle.cs", "Desktop.cs", "Diagnostics.cs", "Setup.cs"]
REFS = ["System.ServiceProcess", "System.Windows.Forms", "System.Drawing", "System.Web.Extensions",
        "System.Security", "System.IO.Compression", "System.IO.Compression.FileSystem"]


class SetupPlacementTests(unittest.TestCase):
    def test_install_checks_before_changes_and_rechecks_after_tray(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        body = src[src.index("    static void Install(string client)"):src.index("    static void Remove()")]
        first = body.index("CheckGuiBeforeChange(true,stage,previous)")
        quiesce = body.index("QuiesceForSetup(true)")
        second = body.index("CheckGuiBeforeChange(true,stage,previous)", quiesce)
        for pattern in ("ServiceRunning(false)", "DeleteOwned(Rollback)", "Directory.Move(", "ClassicEntry(true,"):
            self.assertLess(second, body.index(pattern), pattern)
        self.assertLess(first, quiesce)

    def test_classic_probe_uses_existing_ownership_and_noop_guards(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        body = src[src.index("    static void ClassicEntry("):src.index("    static void Install(string client)")]
        probe = body.index('if(preflight){SetupGuiReadiness.Check(entry', body.index("if(!install)return;"))
        self.assertLess(body.index("if(original!=ClassicHash && !File.Exists(backup))return;"), probe)
        self.assertLess(body.index("if(current)return;"), probe)
        self.assertLess(probe, body.index("File.Copy(gui,tmp)"))

    def test_cleanup_does_not_replace_primary_failure(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        cleanup = src[src.index("    static void CleanupAfter("):src.index("    static void Remove()")]
        self.assertIn("if(primary==null)throw;", cleanup)
        self.assertIn('SetupTrace("cleanup "+location+" failed: "+secondary)', cleanup)
        self.assertIn('CleanupAfter("classic-temp",primary', src)
        self.assertIn('CleanupAfter("stage after install["+phase+"]",primary', src)

    def test_uninstall_checks_before_drop_or_delete(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        body = src[src.index("    static void Remove()"):src.index("    static void SetupTrace(")]
        first = body.index("CheckGuiBeforeChange(false,Desktop.Home,Rollback)")
        second = body.index("CheckGuiBeforeChange(false,Desktop.Home,Rollback)", body.index("CheckIdle()"))
        self.assertLess(first, body.index("QuiesceForSetup(false)"))
        for pattern in ("ClassicEntry(false,", "DropService()", "DeleteOwned("):
            self.assertLess(second, body.index(pattern))


class SetupBehaviorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        windows = os.name == "nt"
        cls.runner = [] if windows else [shutil.which("mono")]
        csc = (str(Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe")
               if windows else shutil.which("mcs"))
        if not csc or not Path(csc).is_file() or (not windows and not cls.runner[0]):
            raise unittest.SkipTest("requires Windows .NET Framework or Mono C# compiler/runtime")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = Path(tmp.name) / "SetupGuiReadinessTests.exe"
        flags = ["-nologo", "-langversion:5", "-codepage:65001", "-platform:x64", "-target:exe", "-main:SetupGuiReadinessTests", "-out:" + str(cls.exe)]
        subprocess.run([csc, *flags, *["-r:" + dep + ".dll" for dep in REFS],
                        *[str(SRC / name) for name in SOURCES], str(HERE / "tests/SetupGuiReadinessTests.cs")],
                       check=True, timeout=45)

    def variant(self, name):
        subprocess.run([*self.runner, str(self.exe), name], check=True, timeout=30)

    def test_does_not_modify_existing_file(self):
        self.variant("available")

    def test_optional_image_not_created(self):
        self.variant("missing")

    def test_busy_is_bounded_and_retry_after_close_works(self):
        self.variant("persistent")

    def test_short_transient_sharing_violation_recovers(self):
        self.variant("transient")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "POSIX root can override read-only files")
    def test_access_denied_does_not_overwrite_or_change_attributes(self):
        self.variant("read-only")

    def test_rejects_foreign_generation_before_checking_files(self):
        self.variant("reject-foreign")

    def test_only_known_gui_filenames(self):
        self.variant("foreign-files")

    def test_rollback_legacy_gui_file_is_checked(self):
        self.variant("rollback-legacy")

    @unittest.skipUnless(os.name == "nt", "requires Windows executable-image mapping")
    def test_running_image_only_accepted_after_natural_exit(self):
        self.variant("mapped-windows")


if __name__ == "__main__":
    unittest.main()
