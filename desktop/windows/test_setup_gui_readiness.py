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
        first = body.index("CheckGuiBeforeChange(true,stage,out hasLive)")
        quiesce = body.index("QuiesceForSetup(true)")
        second = body.index("CheckGuiBeforeChange(true,stage,out hasLive)", quiesce)
        for pattern in ("ServiceRunning(false)", "MoveOwned(Desktop.Home,backup)", "MoveOwned(stage,Desktop.Home)", "ClassicEntry(true,"):
            self.assertLess(second, body.index(pattern), pattern)
        self.assertLess(first, quiesce)
        self.assertNotIn("DeleteOwned(Rollback)", body)
        self.assertLess(body.index("CheckIdle()", quiesce), body.index("ServiceRunning(false)"))

    def test_isolated_backup_restore_and_receipts_outside_rollback_scope(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        body = src[src.index("    static void Install(string client)"):src.index("    static void CleanupAfter(")]
        self.assertIn("string backup=SetupInstallationTree.NewBackup(Parent)", body)
        self.assertIn("ClassicEntry(true,Desktop.Home,old?backup:previous,false)", body)
        self.assertLess(body.index("MoveOwned(Desktop.Home,stage);stageOwned=true"),
                        body.index("if(old)MoveOwned(backup,Desktop.Home)"))
        self.assertLess(body.index("if(old)MoveOwned(backup,Desktop.Home)"),
                        body.index("if(stopped && HasService())ServiceRunning(true)"))
        finally_block = body.index("}finally{CleanupAfter")
        self.assertGreater(body.index("installed-build.txt"), finally_block)
        self.assertGreater(body.index("FinishBackup(backup,Rollback"), finally_block)
        self.assertIn("install committed; advisory receipt not updated", body)

    def test_legacy_never_supplies_compatibility_evidence_unless_verified(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        scope = src[src.index("    static string CheckGuiBeforeChange("):src.index("    static void ClassicEntry(")]
        self.assertNotIn("CheckGeneration(Rollback,", scope)
        self.assertIn("install&&hasLive?Desktop.Home:VerifiedLegacy()", scope)
        self.assertLess(scope.index("if(previousDir==null)return false;"), scope.index("Owned(previousDir);"))
        self.assertLess(scope.index("RequireFile(candidate,previousDir,SafeAcl)"), scope.index("Wfp.HashFile(candidate)"))

    def test_classic_probe_uses_existing_ownership_and_noop_guards(self):
        src = (SRC / "Setup.cs").read_text(encoding="utf-8")
        body = src[src.index("    static void ClassicEntry("):src.index("    static void Install(string client)")]
        probe = body.index('if(preflight){SetupGuiReadiness.Check(entry', body.index("if(!install)return;"))
        self.assertLess(body.index("VerifyClassicEntry(dir,entry,hasBackup)"), body.index("Wfp.HashFile(entry)"))
        self.assertLess(body.index("if(original!=ClassicHash && !hasBackup)return;"), probe)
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
        first = body.index("CheckGuiBeforeChange(false,Desktop.Home,out hasLive)")
        second = body.index("CheckGuiBeforeChange(false,Desktop.Home,out hasLive)", body.index("CheckIdle()"))
        self.assertLess(first, body.index("QuiesceForSetup(false)"))
        for pattern in ("ClassicEntry(false,", "DropService()", "DeleteOwned("):
            self.assertLess(second, body.index(pattern))
        self.assertIn("if(previous!=null){", body)
        self.assertNotIn("DeleteOwned(Rollback)", body)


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

    def variant(self, *args):
        subprocess.run([*self.runner, str(self.exe), *args], check=True, timeout=30)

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

    def test_unverified_legacy_paths_preserved_and_known_good_backup_is_retained(self):
        for shape in ("unmarked", "wrong-marker", "refused-acl", "marker-directory"):
            with self.subTest(shape=shape):
                self.variant("tree:" + shape)

    def test_verified_or_missing_legacy_keeps_normal_fixed_previous(self):
        for shape in ("normal", "no-legacy"):
            with self.subTest(shape=shape):
                self.variant("tree:" + shape)

    def test_file_and_directory_collisions_do_not_clobber(self):
        for shape in ("collision", "file-collision"):
            with self.subTest(shape=shape):
                self.variant("tree:" + shape)

    def test_failures_before_and_after_promotion_restore_exact_previous(self):
        for shape in ("restore-before", "restore-after"):
            with self.subTest(shape=shape):
                self.variant("tree:" + shape)

    def test_unverified_live_cannot_be_treated_as_absent(self):
        self.variant("tree:live-unmarked")

    def test_marker_survives_failed_child_delete_and_unplanned_entry(self):
        for shape in ("marker-last", "late-entry"):
            with self.subTest(shape=shape):
                self.variant("tree:" + shape)

    def test_postcommit_cleanup_failure_does_not_discard_verified_backup(self):
        self.variant("tree:cleanup-failure-post-commit")

    def test_final_root_error_restores_marker_with_original_error(self):
        self.variant("tree:restore-marker")

    def test_restore_will_not_overwrite_new_marker(self):
        self.variant("tree:dont-overwrite-marker")

    def test_parked_marker_cleanup_failure_keeps_original_file(self):
        self.variant("tree:park-cleanup-failure")

    def check_reparse(self, dangling):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            (target / "SGFG-Vue.exe").write_text("unmodified", encoding="utf-8")
            (target / "desktop.owner").write_text("SGFG desktop guard installation v1", encoding="utf-8")
            link = root / "Desktop.rollback"
            if os.name == "nt":
                made = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                                      capture_output=True, timeout=10)
                if made.returncode:
                    self.skipTest("could not create temporary NTFS junction")
            else:
                link.symlink_to(target, target_is_directory=True)
            try:
                if dangling:
                    shutil.rmtree(target)
                self.variant("--reparse", tmp, "dangling" if dangling else "present")
            finally:
                if os.name == "nt":
                    os.rmdir(link)
                else:
                    link.unlink()

    def test_regular_and_dangling_reparse_not_used_for_recovery(self):
        for dangling in (False, True):
            with self.subTest(dangling=dangling):
                self.check_reparse(dangling)

    @unittest.skipUnless(os.name == "nt", "requires Windows CreateDirectoryW")
    def test_native_stage_collision_is_refused(self):
        self.variant("tree:native-stage")

    @unittest.skipUnless(os.name == "nt", "requires Windows directory handles and ACLs")
    def test_native_marker_remove_restore_acl_and_refuse_replaced_identity(self):
        for shape in ("native-root-delete", "native-marker", "native-protected-marker", "native-marker-swap",
                      "native-new-marker", "native-park-collision", "native-park-swap-restore",
                      "native-park-swap-discard"):
            with self.subTest(shape=shape):
                self.variant("tree:" + shape)

    @unittest.skipUnless(os.name == "nt", "requires Windows executable-image mapping")
    def test_running_image_only_accepted_after_natural_exit(self):
        self.variant("mapped-windows")


if __name__ == "__main__":
    unittest.main()
