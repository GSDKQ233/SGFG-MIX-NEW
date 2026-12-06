"""Synthetic supervisor and Guard lock regression; no node, live policy, or UAC."""
import contextlib
import ctypes
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
SOURCES = ["Wfp.cs", "GuardService.cs", "TrayStyle.cs", "Desktop.cs", "Diagnostics.cs", "Setup.cs"]
REFS = ["System.ServiceProcess", "System.Windows.Forms", "System.Drawing", "System.Web.Extensions",
        "System.Security", "System.IO.Compression", "System.IO.Compression.FileSystem"]
SESSION, GENERATION = "1" * 32, "2" * 32


def loaded_supervisor():
    spec = importlib.util.spec_from_file_location("sgfg_stop_fixture", HERE / "sgfg.py")
    sg = importlib.util.module_from_spec(spec)
    # Use the real source, with no access to Windows state or credentials.
    stub_guard = NS(INSTALLED=HERE, APPDATA_LOCAL=HERE, PROGRAMS=HERE, SHARED=HERE,
                    status=Mock(return_value="IDLE"))
    stubs = {"guard_client": stub_guard, "_winapi": NS(), "winreg": NS(), "management": NS()}
    with patch.dict(sys.modules, stubs), patch.object(ctypes, "WinDLL", Mock(return_value=Mock()), create=True):
        spec.loader.exec_module(sg)
    return sg


def state(**changes):
    return dict({"phase": "running", "mode": "tun", "session": SESSION, "generation": GENERATION,
                 "guard": "ACTIVE", "authenticated": True}, **changes)


class StopSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.sg = loaded_supervisor()
        self.sg.save_state = Mock()
        self.sg.stop_child = Mock()
        self.expected = SESSION, GENERATION
        self.clean = state(phase="stopped", authenticated=False, guard="IDLE", stopStage="complete")
        token = patch.object(self.sg.ctypes, "windll", NS(shell32=NS(IsUserAnAdmin=Mock(return_value=True))), create=True)
        token.start()
        self.addCleanup(token.stop)

    def test_release_after_retirement_only_and_authenticated_is_cleared_first(self):
        observed = []
        live = state()
        self.sg.save_state.side_effect = lambda value: observed.append(("state", dict(value)))
        self.sg.stop_child.side_effect = lambda name: observed.append(("retire", name))
        channel = NS(request=lambda op: (observed.append(("request", op)) or "IDLE"))
        self.sg.finish_normal_stop(live, ["sing", "omhy"], channel)
        self.assertEqual(observed[0][1]["phase"], "stopping")
        self.assertEqual(observed[0][1]["stopStage"], "retire")
        self.assertIs(observed[0][1]["authenticated"], False)
        self.assertEqual(observed[1:3], [("retire", "omhy"), ("retire", "sing")])
        self.assertEqual(observed[-1], ("request", "RELEASE"))
        self.assertEqual(live, self.clean)

    def test_timeout_preserves_exact_identity_but_never_authenticated(self):
        live = state()
        channel = Mock()
        channel.request.side_effect = RuntimeError("SGFG Guard response timed out.")
        with self.assertRaisesRegex(RuntimeError, "response timed out") as error:
            self.sg.finish_normal_stop(live, ["sing"], channel)
        self.sg.record_supervisor_error(live, error.exception)
        self.assertEqual((live["phase"], live["stopStage"], live["stopCode"]), ("error", "release", "guard-response-timeout"))
        self.assertIs(live["authenticated"], False)
        self.assertEqual(self.sg.stop_identity(live), self.expected)
        channel.request.assert_called_once_with("RELEASE")

    def test_failed_child_retirement_does_not_release_or_expose_arguments(self):
        live = state()
        channel = Mock()
        self.sg.stop_child.side_effect = subprocess.TimeoutExpired(["fixture/private command"], 5)
        with self.assertRaises(subprocess.TimeoutExpired) as error:
            self.sg.finish_normal_stop(live, ["sing"], channel)
        self.sg.record_supervisor_error(live, error.exception)
        self.assertEqual(live["stopCode"], "child-retirement-failed")
        self.assertNotIn("private command", live["error"])
        self.assertFalse(live["authenticated"])
        channel.request.assert_not_called()

    def test_protected_stop_without_lease_or_with_wrong_ack_cannot_finish(self):
        for channel in (None, NS(request=lambda _: "LOCKED")):
            with self.subTest(channel=channel):
                live = state()
                with self.assertRaises(RuntimeError) as error:
                    self.sg.finish_normal_stop(live, [], channel)
                self.sg.record_supervisor_error(live, error.exception)
                self.assertEqual((live["phase"], live["stopCode"]), ("error", "guard-not-confirmed"))
                self.assertIs(live["authenticated"], False)

    def test_unavailable_stop_is_reported_as_failure_even_after_supervisor_is_gone(self):
        self.sg.active_event = Mock(side_effect=[123, 456, 0])
        self.sg.K.SetEvent.return_value = True
        self.sg.guard.status.side_effect = ["ACTIVE", "UNAVAILABLE", "UNAVAILABLE"]
        self.sg.read_state = Mock(return_value=state())
        result = io.StringIO()
        with patch.object(self.sg.time, "sleep"), contextlib.redirect_stderr(result):
            code = self.sg.stop_protected(self.expected)
        self.assertEqual(code, 1)
        self.assertIn("UNAVAILABLE", result.getvalue())
        self.sg.K.SetEvent.assert_called_once_with(456)
        self.assertEqual(self.sg.guard.status.call_count, 3)

    def test_transient_read_only_guard_failure_can_retry_without_retriggering_stop(self):
        self.sg.active_event = Mock(side_effect=[123, 456, 0])
        self.sg.K.SetEvent.return_value = True
        self.sg.guard.status.side_effect = ["ACTIVE", "UNAVAILABLE", "IDLE"]
        self.sg.read_state = Mock(side_effect=[state(), self.clean])
        with patch.object(self.sg.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.sg.stop_protected(self.expected), 0)
        self.sg.K.SetEvent.assert_called_once_with(456)
        self.assertEqual(self.sg.guard.status.call_count, 3)

    def test_current_local_proxy_stops_while_old_protected_snapshot_still_says_running(self):
        calls = []
        current = state(mode="proxy", guard="IDLE", session="a" * 32, generation="b" * 32, phase="error")
        scoped = self.sg.stop_event_name(current["session"])
        handles = iter([123, 456, 0])
        self.sg.active_event = Mock(side_effect=lambda write, name=None: calls.append(("open", write, name)) or next(handles))
        self.sg.K.SetEvent.return_value = True
        self.sg.guard.status.side_effect = lambda: calls.append("guard") or "IDLE"
        self.sg.read_state = Mock(side_effect=lambda tun: calls.append(("read", tun)) or (state() if tun else current))
        with contextlib.redirect_stdout(io.StringIO()) as result:
            self.assertEqual(self.sg.stop_local("IDLE"), 0)
        self.assertIn("local session stopped", result.getvalue())
        self.assertEqual(calls, [("open", False, None), "guard", ("read", False), ("open", True, scoped),
                                 ("open", False, None), "guard"])
        self.sg.K.SetEvent.assert_called_once_with(456)

    def test_delayed_protected_approval_cannot_stop_a_new_local_proxy(self):
        self.sg.active_event = Mock(return_value=123)
        self.sg.K.SetEvent = Mock()
        self.sg.guard.status.return_value = "IDLE"
        self.sg.read_state = Mock(return_value=state(mode="proxy", guard="IDLE"))
        with self.assertRaisesRegex(RuntimeError, "no longer active"):
            self.sg.stop_protected(self.expected)
        self.sg.active_event.assert_called_once_with(write=False)
        self.sg.K.SetEvent.assert_not_called()
        self.sg.K.CloseHandle.assert_called_once_with(123)

    def test_delayed_protected_approval_cannot_stop_a_different_tun_generation_or_session(self):
        for live in (state(generation="a" * 32), state(session="a" * 32), state(phase="stopped")):
            with self.subTest(live=live):
                self.sg.active_event = Mock(return_value=123)
                self.sg.K.SetEvent.reset_mock()
                self.sg.guard.status.return_value = "ACTIVE"
                self.sg.read_state = Mock(return_value=live)
                with self.assertRaisesRegex(RuntimeError, "changed|not ready"):
                    self.sg.stop_protected(self.expected)
                self.sg.active_event.assert_called_once_with(write=False)
                self.sg.K.SetEvent.assert_not_called()

    def test_after_pinning_old_tun_event_only_old_generation_observes_its_signal(self):
        old_generation, new_generation = GENERATION, "a" * 32
        old_event = self.sg.stop_event_name(SESSION, old_generation)
        names = {old_event: 456, self.sg.stop_event_name(SESSION, new_generation): 789}
        signal = set()
        self.sg.guard.status.side_effect = ["ACTIVE", "IDLE"]
        self.sg.read_state = Mock(side_effect=[state(), self.clean | {"generation": new_generation}])
        self.sg.active_event = Mock(side_effect=lambda write, name=None: names[name] if name else 123)
        self.sg.wait_for_stop_event_close = Mock()
        self.sg.K.SetEvent.side_effect = lambda actual: signal.add(actual) or True
        self.sg.win = NS(WaitForSingleObject=Mock(side_effect=lambda h, _: 0 if h in signal else 258))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.sg.stop_protected(self.expected), 1)
        self.sg.K.SetEvent.assert_called_once_with(names[old_event])
        self.assertFalse(self.sg.stop_requested(123, 789, True, 0))
        self.assertTrue(self.sg.stop_requested(123, 456, True, 0))

    def test_local_explicit_request_never_signals_another_proxy_or_delegates_to_tun(self):
        self.sg.guard.status.return_value = "IDLE"
        self.sg.read_state = Mock(return_value=state(mode="proxy", guard="IDLE", session="a" * 32))
        self.sg.active_event = Mock(return_value=123)
        with self.assertRaisesRegex(RuntimeError, "session changed"):
            self.sg.stop_local("IDLE", expected_local=SESSION)
        self.sg.active_event.assert_called_once_with(write=False)
        self.sg.K.SetEvent.assert_not_called()
        with patch.object(self.sg, "stop_local", Mock(return_value=1)) as local, patch.object(sys, "argv",
                ["sgfg.py", "stop", "--local-session", SESSION]), patch.object(self.sg.sp, "call") as invoke:
            self.sg.guard.status.return_value = "ACTIVE"
            self.assertEqual(self.sg.main(), 1)
            local.assert_called_once_with("ACTIVE", expected_local=SESSION)
            invoke.assert_not_called()

    def test_same_cohort_arguments_without_actual_elevation_do_not_authorize_stop(self):
        self.sg.ctypes.windll.shell32.IsUserAnAdmin.return_value = False
        self.sg.active_event = Mock()
        with self.assertRaisesRegex(RuntimeError, "elevated"):
            self.sg.stop_protected(self.expected)
        self.sg.active_event.assert_not_called()
        self.sg.K.SetEvent.assert_not_called()

    def test_protected_event_requires_hardened_acl_and_refuses_existing_native_object(self):
        class FixtureLastError:
            def __init__(self):
                self.code = 183
        old = FixtureLastError()
        statuses = []
        def convert(sddl, _, p, __):
            statuses.append(sddl)
            ctypes.cast(p, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(19)
            return True
        self.sg.guard.A = object()
        self.sg.guard.api = Mock(return_value=convert)
        self.sg.K.CreateEventW.return_value = 456
        with patch.object(ctypes, "set_last_error", Mock(), create=True), patch.object(ctypes, "get_last_error",
                lambda: old.code, create=True):
            with self.assertRaisesRegex(RuntimeError, "already exists"):
                self.sg.create_stop_event(*self.expected)
        self.assertEqual(statuses, ["O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"])
        self.sg.K.CloseHandle.assert_called_once_with(456)
        self.sg.K.LocalFree.assert_called_once()
        called = self.sg.K.CreateEventW.call_args.args
        self.assertIsNotNone(called[0])
        self.assertEqual(called[3], self.sg.stop_event_name(*self.expected))
        self.sg.K.SetEvent.assert_not_called()

    def test_arming_protected_receipt_must_include_valid_generation(self):
        baseline = (SESSION, None)
        self.assertEqual(self.sg.stop_verdict("IDLE", True, True, True, baseline, self.clean)[0], 0)
        self.assertEqual(self.sg.stop_verdict("IDLE", True, True, True, baseline,
                                            self.clean | {"generation": None})[0], 1)

    def test_status_exposes_verified_machine_receipt_without_overwriting_live_proxy(self):
        current = state(mode="proxy", guard="IDLE", session="a" * 32, generation="b" * 32)
        machine = self.clean | {"node": "synthetic-details-not-in-receipt"}
        self.sg.read_state = Mock(side_effect=lambda tun: machine if tun else current)
        self.sg.active_event = Mock(return_value=345)
        result = self.sg.session_status_snapshot(True, "IDLE")
        self.assertTrue(result["localProxyActive"])
        self.sg.active_event.assert_called_once_with(write=False, name=self.sg.stop_event_name(current["session"]))
        self.sg.K.CloseHandle.assert_called_once_with(345)
        self.assertEqual(result["lastProtectedStop"], {"session": SESSION, "generation": GENERATION})
        self.assertEqual(result["session"], current["session"])
        self.assertEqual(result["mode"], "proxy")
        self.assertTrue(result["authenticated"])

    def test_generic_event_and_stale_mirror_do_not_prove_a_live_proxy(self):
        local = state(mode="proxy", guard="IDLE", localProxyActive=True)
        self.sg.read_state = Mock(side_effect=lambda tun: self.clean if tun else local)
        for open_result in (0, RuntimeError("scope inaccessible"), PermissionError("scope denied")):
            with self.subTest(open_result=open_result):
                self.sg.active_event = Mock(return_value=0 if isinstance(open_result, Exception) else open_result,
                                            side_effect=open_result if isinstance(open_result, Exception) else None)
                result = self.sg.session_status_snapshot(True, "IDLE")
                self.assertTrue(result["active"])  # An unrecognized session still blocks duplicate starts.
                self.assertIs(result["localProxyActive"], False)
                self.assertIs(result["authenticated"], False)
                self.sg.active_event.assert_called_once_with(write=False, name=self.sg.stop_event_name(SESSION))
        self.sg.K.CloseHandle.assert_not_called()
        self.sg.K.SetEvent.assert_not_called()

    def test_proxy_read_does_not_confirm_other_guard_or_retired_scope(self):
        local = state(mode="proxy", guard="IDLE", localProxyActive=True)
        self.sg.read_state = Mock(side_effect=lambda tun: self.clean if tun else local)
        self.sg.active_event = Mock(return_value=456)
        for active, observed, patch_state in ((True, "UNAVAILABLE", {}), (False, "IDLE", {}),
                                               (True, "IDLE", {"phase": "stopped"}),
                                               (True, "IDLE", {"session": "bad"})):
            with self.subTest(active=active, observed=observed, patch_state=patch_state):
                self.sg.read_state.side_effect = lambda tun: self.clean if tun else local | patch_state
                result = self.sg.session_status_snapshot(active, observed)
                self.assertFalse(result["localProxyActive"])
                self.assertFalse(result["authenticated"])
        self.sg.active_event.assert_not_called()

    def test_exact_proxy_event_can_stop_a_faulted_session_but_cannot_report_auth(self):
        local = state(mode="proxy", guard="IDLE")
        self.sg.active_event = Mock(return_value=456)
        for details in ({"phase": "error"}, {"authenticated": "true"}, {"authenticated": 1}):
            with self.subTest(details=details):
                self.sg.read_state = Mock(side_effect=lambda tun: {} if tun else local | details)
                result = self.sg.session_status_snapshot(True, "IDLE")
                self.assertIs(result["localProxyActive"], True)
                self.assertIs(result["authenticated"], False)
        self.sg.K.SetEvent.assert_not_called()

    def test_machine_receipt_remains_visible_when_user_mirror_is_absent(self):
        self.sg.read_state = Mock(side_effect=lambda tun: self.clean if tun else {})
        result = self.sg.session_status_snapshot(False, "IDLE")
        self.assertEqual(result["lastProtectedStop"], {"session": SESSION, "generation": GENERATION})
        self.assertFalse(result["active"])

    def test_stale_machine_or_forged_user_receipt_is_never_published(self):
        forged = self.clean | {"lastProtectedStop": {"session": SESSION, "generation": GENERATION}}
        for live, actual in (
            ("UNAVAILABLE", self.clean), ("LOCKED", self.clean), ("ACTIVE", self.clean),
            ("IDLE", self.clean | {"phase": "running"}), ("IDLE", self.clean | {"stopStage": "release"}),
            ("IDLE", self.clean | {"guard": "STOPPING"}), ("IDLE", self.clean | {"authenticated": True}),
            ("IDLE", self.clean | {"generation": ""}), ("IDLE", {}),
        ):
            with self.subTest(live=live, machine=actual):
                self.sg.read_state = Mock(side_effect=lambda tun: actual if tun else forged)
                self.assertNotIn("lastProtectedStop", self.sg.session_status_snapshot(False, live))

    def test_confirm_requires_the_original_supervisor_receipt(self):
        self.assertEqual(self.sg.stop_verdict("IDLE", True, True, True, self.expected, self.clean)[0], 0)
        for value in (self.clean | {"generation": "f" * 32}, self.clean | {"session": "f" * 32},
                      self.clean | {"stopStage": "release"}, self.clean | {"authenticated": True},
                      self.clean | {"phase": "error"}, self.clean | {"guard": "UNAVAILABLE"}, {}):
            with self.subTest(receipt=value):
                self.assertEqual(self.sg.stop_verdict("IDLE", True, True, True, self.expected, value)[0], 1)

    def test_guard_quarantine_requires_explicit_recovery_and_unknown_is_not_idle(self):
        for observed in ("OFFLINE", "STOPPING", "ACTIVE", "ARMING", "UNAVAILABLE"):
            with self.subTest(observed=observed):
                self.assertEqual(self.sg.stop_verdict(observed, True, True, True, self.expected, self.clean)[0], 1)
        code, message = self.sg.stop_verdict("LOCKED", True, False, False, None, {})
        self.assertEqual(code, 2)
        self.assertIn("explicit Recover Network", message)
        self.assertEqual(self.sg.stop_verdict("IDLE", True, False, False, None, {})[0], 0)
        self.assertEqual(self.sg.stop_verdict("OFFLINE", False, True, False, None, {})[0], 0)

    def test_status_never_uses_stale_auth_to_claim_current_connection(self):
        for active, status, phase in ((False, "ACTIVE", "running"), (True, "UNAVAILABLE", "running"),
                                      (True, "STOPPING", "running"), (True, "ACTIVE", "error")):
            with self.subTest(active=active, status=status, phase=phase):
                old = state(phase=phase)
                self.sg.read_state = Mock(return_value=old)
                got = self.sg.session_status_snapshot(active, status)
                self.assertFalse(got["authenticated"])
                self.assertIs(got["active"], active)
                self.assertEqual(got["guard"], status)
                self.assertTrue(old["authenticated"])  # Read-only diagnostic normalization.
        self.sg.read_state = Mock(return_value=state())
        self.assertTrue(self.sg.session_status_snapshot(True, "ACTIVE")["authenticated"])

    def test_proxy_stop_needs_no_tun_release_or_receipt(self):
        live = state(mode="proxy", guard="IDLE")
        self.sg.finish_normal_stop(live, [], None)
        self.assertFalse(live["authenticated"])
        self.assertEqual(live["phase"], "stopped")
        self.assertEqual(self.sg.stop_verdict("IDLE", True, True, False, None, {})[0], 0)


class GuardStopLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        windows = os.name == "nt"
        csc = (str(Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe")
               if windows else shutil.which("mcs"))
        cls.prefix = [] if windows else [shutil.which("mono")]
        if not csc or not Path(csc).is_file() or (not windows and not cls.prefix[0]):
            raise unittest.SkipTest("requires Windows .NET Framework or Mono C# compiler/runtime")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = Path(tmp.name) / "GuardStopLifecycleTests.exe"
        subprocess.run([csc, "-nologo", "-langversion:5", "-codepage:65001", "-platform:x64",
                        "-target:exe", "-main:GuardStopLifecycleTests", "-out:" + str(cls.exe),
                        *["-r:" + dll + ".dll" for dll in REFS],
                        *[str(HERE / "desktop-src" / file) for file in SOURCES],
                        str(HERE / "tests/GuardStopLifecycleTests.cs")], check=True, timeout=45)

    def run_case(self, name):
        subprocess.run([*self.prefix, str(self.exe), name], check=True, timeout=15)

    def test_process_monitor_and_guard_lock_can_progress_concurrently(self):
        self.run_case("parallel")

    def test_delayed_exit_does_not_change_a_replaced_or_stopping_backend(self):
        self.run_case("stale")

    def test_committed_wfp_removal_is_reported_before_faulty_session_close(self):
        self.run_case("committed")

    def test_uncommitted_wfp_removal_leaves_idle_unpublished_and_preserves_original_error(self):
        self.run_case("not-committed")

    @unittest.skipUnless(os.name == "nt", "requires Windows Framework Process.Exited")
    def test_real_framework_process_exit_and_dispose(self):
        self.run_case("windows")

    def test_native_protected_scope_requires_exact_live_generation_and_strict_arguments(self):
        self.run_case("scope")

    def test_tray_only_displays_live_guard_and_exact_proxy_scope_as_healthy(self):
        self.run_case("tray-health")

    def test_tray_click_dispatches_the_displayed_scope_without_retargeting(self):
        self.run_case("tray-click")


class GuardStopPlacementTests(unittest.TestCase):
    def test_tray_stop_captures_before_async_dispatch_and_invalidates_stale_polls(self):
        source = (HERE / "desktop-src/Desktop.cs").read_text(encoding="utf-8")
        click = source[source.index('            stop = Item('):source.index('            picker = Item(')]
        self.assertLess(click.index("last.View"), click.index("Run(delegate"))
        self.assertIn('scope.Stop(target=>Check(Desktop.Elevate("stop-tun",null,true,target))', click)
        self.assertIn('Desktop.Python("stop","--local-session",session)', click)
        self.assertNotIn('Desktop.Guard()', click)
        self.assertIn('}, "连接已停止", true);', click)
        poll = source[source.index("        void Poll()"):source.index("        void Apply(")]
        self.assertIn("if(version==statusVersion)", poll)
        run = source[source.index("        void Run(Action action,"):source.index("        protected override void Dispose(")]
        self.assertLess(run.index("++statusVersion"), run.index("ClearStatus("))
        self.assertLess(run.index("ClearStatus("), run.rindex("Refresh()"))

    def test_retirement_and_recovery_gates_precede_removal(self):
        source = (HERE / "desktop-src/GuardService.cs").read_text(encoding="utf-8")
        release = source[source.index("        internal void Release("):source.index("        internal void Gone(")]
        self.assertLess(release.index("Owner(id)"), release.index("RequireRetired()"))
        self.assertLess(release.index("RequireRetired()"), release.index("ForgetBackend()"))
        self.assertLess(release.index("ForgetBackend()"), release.index("RemoveBarrierAndReportIdle()"))
        recover = source[source.index("        internal void Recover("):source.index("        public void Dispose()")]
        self.assertLess(recover.index('phase != "LOCKED"'), recover.index("CloseLive()"))
        self.assertLess(recover.index("Link.HasTun()"), recover.index("ForgetBackend()"))
        self.assertLess(recover.index("ForgetBackend()"), recover.index("RemoveBarrierAndReportIdle()"))


if __name__ == "__main__":
    unittest.main()
