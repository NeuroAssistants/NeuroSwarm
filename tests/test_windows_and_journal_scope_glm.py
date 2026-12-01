"""Regression tests for Windows VM telemetry/AppData/WSL/harnesses and shared-file step scope."""
from __future__ import annotations

import ctypes
import datetime
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "backend")]

import activity_inspector as ai
import activity_shipper
import detector
import event_evidence
import work_journal as wj
from db import Database


def _set_filetime(ft: detector._WIN_FILETIME, val_100ns: int) -> None:
    ft.dwLowDateTime = val_100ns & 0xFFFFFFFF
    ft.dwHighDateTime = (val_100ns >> 32) & 0xFFFFFFFF


class FakeKernel32:
    def __init__(self, rss_bytes: int = 0):
        self.rss_bytes = rss_bytes
        self.proc_times: dict[int, tuple[int, int, int]] = {}
        self.sys_times: tuple[int, int, int] = (0, 0, 0)
        self.closed_handles: list[int] = []
        self.OpenProcess = self._open_process

    def _open_process(self, access: int, inherit: bool, pid: int) -> int:
        return pid if pid in self.proc_times else 0

    def GetCurrentProcess(self) -> int:
        return 9999

    def K32GetProcessMemoryInfo(self, handle, counters_ptr, cb: int) -> int:
        counters = ctypes.cast(counters_ptr, ctypes.POINTER(detector._WIN_PROCESS_MEMORY_COUNTERS)).contents
        counters.WorkingSetSize = self.rss_bytes
        return 1

    def GetProcessTimes(self, handle, creation_p, exit_p, kernel_p, user_p) -> int:
        pid = int(handle.value or 0) if isinstance(handle, ctypes.c_void_p) else int(handle or 0)
        if pid not in self.proc_times:
            return 0
        created, k_time, u_time = self.proc_times[pid]
        _set_filetime(ctypes.cast(creation_p, ctypes.POINTER(detector._WIN_FILETIME)).contents, created)
        _set_filetime(ctypes.cast(kernel_p, ctypes.POINTER(detector._WIN_FILETIME)).contents, k_time)
        _set_filetime(ctypes.cast(user_p, ctypes.POINTER(detector._WIN_FILETIME)).contents, u_time)
        return 1

    def GetSystemTimes(self, idle_p, kernel_p, user_p) -> int:
        idle, kernel, user = self.sys_times
        _set_filetime(ctypes.cast(idle_p, ctypes.POINTER(detector._WIN_FILETIME)).contents, idle)
        _set_filetime(ctypes.cast(kernel_p, ctypes.POINTER(detector._WIN_FILETIME)).contents, kernel)
        _set_filetime(ctypes.cast(user_p, ctypes.POINTER(detector._WIN_FILETIME)).contents, user)
        return 1

    def CloseHandle(self, handle) -> int:
        val = int(handle.value or 0) if isinstance(handle, ctypes.c_void_p) else int(handle or 0)
        self.closed_handles.append(val)
        return 1


class FakeWinDLL:
    def __init__(self, kernel32: FakeKernel32):
        self.kernel32 = kernel32


class WindowsVmFixesTests(unittest.TestCase):
    def setUp(self):
        detector._WIN_CPU_PREV.clear()
        detector._WIN_SYS_PREV = None

    def tearDown(self):
        detector._WIN_CPU_PREV.clear()
        detector._WIN_SYS_PREV = None

    def test_only_complete_literal_reads_can_share_output_from_a_private_directory(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ai, "_CAPTURE", object()):
            shared = Path(tmp) / "shared.txt"
            shared.write_text("public")
            command = f"cat '{shared}'"
            self.assertEqual(ai.execution_detail(command, "public", 0).get("_literal_read_operand"), str(shared))
            for other in ("python " + str(shared), command + "; hostname", command + " " * 4100 + "; hostname"):
                self.assertNotIn("_literal_read_operand", ai.execution_detail(other, "", 0))

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_native_windows_metrics_and_mounted_project_file(self):
        self.assertGreater(detector._read_windows_self_rss_mb(), 0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "shared file.txt"
            target.write_text("recorded")
            mounted = "/mnt/" + target.drive[0].lower() + target.as_posix()[2:]
            mapped = ai._wsl_mount_to_windows(mounted, root)
            self.assertEqual(Path(mapped), target)
            with patch.object(ai, "_scope", return_value=ai.Scope([root])):
                self.assertEqual(Path(ai._shared_file_target(mapped, root)), target)

    def test_windows_self_rss_load_uptime_and_cpu_delta(self):
        fake_k32 = FakeKernel32(rss_bytes=int(34.5 * 1024 * 1024))
        now_epoch = 1_796_127_000.0
        created_100ns = detector._WIN_EPOCH_100NS + int((now_epoch - 420) * 10_000_000)
        fake_k32.proc_times[6528] = (created_100ns, 20_000_000, 30_000_000)
        fake_k32.sys_times = (100_000_000, 150_000_000, 50_000_000)
        csv_out = '"antigravity.exe","6528","Console","1","248,116 K"\r\n"svchost.exe","888","Services","0","12,000 K"\r\n'

        with (
            patch.object(detector, "ctypes", wraps=ctypes) as mock_ct,
            patch.object(detector.platform, "system", return_value="Windows"),
            patch.object(detector.subprocess, "check_output", return_value=csv_out),
            patch.object(detector.os, "cpu_count", return_value=4),
            patch.object(detector.time, "time", return_value=now_epoch),
            patch.object(detector.time, "monotonic", side_effect=[100.0, 110.0]),
            patch.object(detector, "_read_windows_mem_mb", return_value=(16316.4, 6082.2)),
        ):
            mock_ct.windll = FakeWinDLL(fake_k32)
            snap1 = detector.collect_host_snapshot(host_id="WIN-LAB")
            self.assertEqual(snap1["agent_rss_mb"], 34.5)
            self.assertEqual(snap1["load_1m"], 0.0)
            ag1 = [p for p in snap1["processes"] if p["pid"] == 6528][0]
            self.assertEqual(ag1["uptime_sec"], 420)
            self.assertEqual(ag1["cpu_pct"], 0.0)

            fake_k32.proc_times[6528] = (created_100ns, 30_000_000, 45_000_000)
            fake_k32.sys_times = (300_000_000, 450_000_000, 150_000_000)
            snap2 = detector.collect_host_snapshot(host_id="WIN-LAB")
            self.assertEqual(snap2["load_1m"], 2.0)
            ag2 = [p for p in snap2["processes"] if p["pid"] == 6528][0]
            self.assertEqual(ag2["cpu_pct"], 25.0)
            self.assertEqual(ag2["rss_mb"], 242.3)
            self.assertIn(6528, fake_k32.closed_handles)
            self.assertNotIn(888, detector._WIN_CPU_PREV)

    def test_windows_managed_installations_detect_appdata_and_exe_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp) / "AppData" / "Roaming"
            runtimes = appdata / "OpenBot" / "provider-runtimes"
            ag_exe = runtimes / "antigravity" / "win32-x64" / "1.5.21" / "bin" / "antigravity.exe"
            pi_cmd = runtimes / "pi" / "win32-x64" / "0.9.4" / "pi.cmd"
            ag_exe.parent.mkdir(parents=True)
            pi_cmd.parent.mkdir(parents=True)
            ag_exe.write_bytes(b"MZ")
            pi_cmd.write_text("@echo off\r\n")
            pi_profile = Path(tmp) / ".pi" / "agent"
            (pi_profile / "sessions").mkdir(parents=True)

            with (
                patch.dict(
                    os.environ,
                    {
                        "APPDATA": str(appdata),
                        "SWARMCONTROL_OPENBOT_CONFIG": "",
                        "PI_CODING_AGENT_DIR": str(pi_profile),
                    },
                    clear=False,
                ),
                patch.object(detector.Path, "home", return_value=Path(tmp)),
                patch.object(detector, "_list_safe_processes", return_value=[]),
                patch.object(detector, "_list_running_systemd_units", return_value=[]),
                patch.object(detector.shutil, "which", return_value=None),
            ):
                snap = detector.collect_host_snapshot(host_id="WIN-LAB")
                by_id = {h["id"]: h for h in snap["harnesses"]}
                self.assertEqual(by_id["antigravity-gemini"]["status"], "installed")
                self.assertIn("managed:antigravity/win32-x64/1.5.21/bin/antigravity.exe", by_id["antigravity-gemini"]["evidence"])
                self.assertEqual(by_id["pi"]["status"], "installed")
                self.assertIn("managed:pi/win32-x64/0.9.4/pi.cmd", by_id["pi"]["evidence"])

    def test_workspaces_skip_appdata_and_group_top_folders_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            user_root = Path(tmp) / "lab"
            (user_root / "AppData" / "Local" / "Microsoft" / "Windows" / "WebCache").mkdir(parents=True)
            (user_root / "AppData" / "Local" / "Microsoft" / "Windows" / "WebCache" / "WebCacheV01.dat").write_text("cache")
            (user_root / "OpenBot" / "Shared" / "project").mkdir(parents=True)
            (user_root / "OpenBot" / "Shared" / "project" / "main.rs").write_text("fn main() {}\n")

            scope = ai.Scope([user_root], host_id="WIN-LAB")
            snap = ai.collect_activity(scope)
            ws = snap["workspaces"][0]
            self.assertEqual(ws["file_count"], 1)
            self.assertEqual(ws["folders"], [{"name": "OpenBot", "files": 1}])
            self.assertEqual(ws["recent_files"][0]["rel_path"], "OpenBot/Shared/project/main.rs")
            self.assertNotIn("WebCache", json.dumps(ws))

            fallback_ws = activity_shipper._collect_workspaces([user_root], {}, host_id="WIN-LAB")[0]
            self.assertEqual(fallback_ws["file_count"], 1)
            self.assertEqual(fallback_ws["folders"], [{"name": "OpenBot", "files": 1}])
            self.assertNotIn("WebCache", json.dumps(fallback_ws))

    def test_windows_activity_harnesses_use_tasklist_and_pi_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            pi_sessions = Path(tmp) / ".pi" / "agent" / "sessions"
            pi_sessions.mkdir(parents=True)
            csv_out = '"OpenBot.exe","10676","Console","1","867,430 K"\r\n"antigravity.exe","6528","Console","1","248,116 K"\r\n'
            fake_proc = MagicMock(stdout=csv_out)
            with (
                patch.object(ai.sys, "platform", "win32"),
                patch.object(ai.subprocess, "run", return_value=fake_proc),
                patch.object(ai, "HOME", Path(tmp)),
                patch.dict(os.environ, {"PI_CODING_AGENT_DIR": ""}, clear=False),
                patch.object(ai.shutil, "which", return_value=None),
            ):
                hs = {h["id"]: h for h in ai.harnesses()}
                self.assertEqual(hs["openbot"]["status"], "running")
                self.assertEqual(hs["antigravity"]["status"], "running")
                self.assertIn("pi", hs)

    def test_wsl_mount_path_translation_for_windows_sessions(self):
        self.assertEqual(
            ai._wsl_mount_to_windows("/mnt/c/Users/lab/OpenBot/Shared/doc.md", r"C:\Users\lab"),
            str(Path("C:/Users/lab/OpenBot/Shared/doc.md")),
        )
        # Linux internal WSL paths stay untouched so they are rejected as outside_scope
        self.assertEqual(ai._wsl_mount_to_windows("/home/lab/work/doc.md", r"C:\Users\lab"), "/home/lab/work/doc.md")
        # Non-Windows sessions never rewrite `/mnt/...`
        self.assertEqual(ai._wsl_mount_to_windows("/mnt/c/file.txt", "/var/lib/openbot"), "/mnt/c/file.txt")


class SharedFileStepScopeAndRootsTests(unittest.TestCase):
    def test_session_in_private_agent_folder_keeps_output_and_previews_for_approved_shared_files(self):
        now = time.time()
        stamp = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            agent_private = Path(tmp) / "Agents" / "agent-11111111-2222-3333-4444-555555555555"
            project = Path(tmp) / "Shared" / "swarm-product"
            repo = Path(tmp) / "Shared" / "NeuroSwarm"
            for d in (agent_private, project, repo):
                d.mkdir(parents=True)
            target = repo / "README.md"
            target.write_text("# NeuroSwarm\n")
            priv = agent_private / "notes.txt"
            priv.write_text("secret\n")

            db = Database(Path(tmp) / "journal.db")
            self.addCleanup(db.close)
            conn = sqlite3.connect(db.db_path)
            self.addCleanup(conn.close)

            snap = {
                "host_id": "agent-master",
                "sessions": [
                    {
                        "agent_name": "worker",
                        "host_id": "agent-master",
                        "harness": "antigravity",
                        "workspace": str(agent_private),
                        "session_id": "antigravity:conv-1",
                        "steps": [
                            {
                                "category": "file_read",
                                "tool": "read_file",
                                "time": stamp,
                                "label": "Read README.md",
                                "status": "completed",
                                "file_basis": "confirmed",
                                "files": [str(target)],
                                "text_previews": [{"path": str(target), "text": "# NeuroSwarm\n", "truncated": False, "source": "tool_result"}],
                                "src": "aglog1:100:0",
                            },
                            {
                                "category": "shell",
                                "tool": "run_command",
                                "time": stamp,
                                "label": "Read a file",
                                "status": "completed",
                                "program": "cat",
                                "command": f"cat {target}",
                                "command_input": f"cat {target}",
                                "literal_file_read": True,
                                "command_output": "# NeuroSwarm\n",
                                "exit_code": 0,
                                "files": [str(target)],
                                "src": "aglog1:200:0",
                            },
                            {
                                "category": "shell",
                                "tool": "run_command",
                                "time": stamp,
                                "label": "Read a file",
                                "status": "completed",
                                "program": "cat",
                                "command": f"cat {target} {priv}",
                                "command_input": f"cat {target} {priv}",
                                "command_output": "# NeuroSwarm\nsecret\n",
                                "exit_code": 0,
                                "files": [str(target), str(priv)],
                                "src": "aglog1:300:0",
                            },
                        ],
                    }
                ],
            }
            with patch.dict(os.environ, {"SWARMCONTROL_SHARE_COMMANDS": "1", "SWARMCONTROL_SHARE_COMMAND_OUTPUT": "1", "SWARMCONTROL_SHARE_FILE_PREVIEWS": "1"}):
                wj.record(conn, snap, {"worker"}, project, now, ai.Scope([repo]))

            rows = db.query_all("SELECT id FROM events WHERE event_type='observed_step' ORDER BY id")
            self.assertEqual(len(rows), 3)

            ev_read = event_evidence.detail(db, 1, rows[0]["id"])
            self.assertEqual(ev_read["files"], ["NeuroSwarm/README.md"])
            self.assertEqual(len(ev_read["text_previews"]), 1)
            self.assertEqual(ev_read["text_previews"][0]["text"], "# NeuroSwarm\n")

            ev_cat = event_evidence.detail(db, 1, rows[1]["id"])
            self.assertEqual(ev_cat["files"], ["NeuroSwarm/README.md"])
            self.assertEqual(ev_cat["command_output"], "# NeuroSwarm\n")
            self.assertEqual(ev_cat["exit_code"], 0)

            ev_mixed = event_evidence.detail(db, 1, rows[2]["id"])
            self.assertEqual(ev_mixed["files"], ["NeuroSwarm/README.md"])
            self.assertIsNone(ev_mixed["command_output"])
            self.assertEqual(ev_mixed["output_reason"], "outside_scope")

    def test_journal_extra_scope_auto_shared_is_opt_in_and_excludes_private_agents(self):
        with tempfile.TemporaryDirectory() as tmp:
            ob_root = Path(tmp) / "OpenBot"
            agent_private = ob_root / "Agents" / "agent-11111111-2222-3333-4444-555555555555"
            shared_team = ob_root / "Shared" / "granja-ingresos"
            project = shared_team / "swarm-product"
            existing_repo = shared_team / "NeuroSwarm"
            new_candidate = shared_team / "NeuroSwarm-evidencia-dic01"
            for d in (agent_private, project, existing_repo, new_candidate):
                d.mkdir(parents=True)
            (new_candidate / "app.js").write_text("1\n")
            (agent_private / "secret.txt").write_text("x\n")

            base_env = {
                "SWARMCONTROL_OPENBOT_ROOT": str(ob_root),
                "SWARMCONTROL_ACTIVITY_ADAPTERS": "openbot",
                "SWARMCONTROL_OPENBOT_SHARED": "granja-ingresos",
                "SWARMCONTROL_JOURNAL_ROOTS": str(existing_repo),
            }
            with patch.dict(os.environ, {**base_env, "SWARMCONTROL_JOURNAL_AUTO_SHARED": "0"}, clear=False):
                default_extra = wj.journal_extra_scope(project)
                self.assertFalse(default_extra.contains(str(new_candidate / "app.js")))

            with patch.dict(os.environ, {**base_env, "SWARMCONTROL_JOURNAL_AUTO_SHARED": "1",
                                         "SWARMCONTROL_OPENBOT_SHARED": str(agent_private)}, clear=False):
                self.assertFalse(wj.journal_extra_scope(project).contains(str(agent_private / "secret.txt")))
            with patch.dict(os.environ, {**base_env, "SWARMCONTROL_JOURNAL_AUTO_SHARED": "1"}, clear=False):
                optin_extra = wj.journal_extra_scope(project)
                self.assertTrue(optin_extra.contains(str(new_candidate / "app.js")))
                self.assertFalse(optin_extra.contains(str(agent_private / "secret.txt")))


if __name__ == "__main__":
    unittest.main()
