"""Events that lost their output or file (December 2026 report), through the real journal.

1. Antigravity writes a command's result in the GENERIC record that follows the planner response, one per call and
   in order ("Command exited with code N." / "Command output:" / "No output from the command." / a background task
   with no result yet). Output and exit code must reach the event; a file call between two commands must not shift
   the results. Its workspace URI may be percent-encoded (a folder with a space).
2. A script that starts with `set -e`, or exports one variable, keeps its output; printing the environment does not.
3. A read or edit of a file the journal may not share says why (outside the shared folders, or a protected file)
   instead of an empty Files panel.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "agent"), str(Path(__file__).resolve().parent)]

try:
    from .test_capture_incremental import append, stamp
except ImportError:
    from test_capture_incremental import append, stamp

import activity_inspector as ai
import activity_shipper
import event_evidence
import work_journal as wj
from db import Database

ON = {"SWARMCONTROL_SHARE_COMMANDS": "1", "SWARMCONTROL_SHARE_COMMAND_OUTPUT": "1", "SWARMCONTROL_SHARE_FILE_PREVIEWS": "1",
      "PI_CODING_AGENT_DIR": "", "PI_CODING_AGENT_SESSION_DIR": "", "HERMES_HOME": "", "CODEX_HOME": "",
      "CLAUDE_CONFIG_DIR": "", "XDG_DATA_HOME": ""}
TRACE = 'Traceback (most recent call last):\n  File "tools/check.py", line 1\nValueError: totals differ'


def result(code=None, output=None, background=False, preview=False):
    head = f"Created At: {stamp(1)}\nCompleted At: {stamp(2)}\n"
    if background:
        return head + "Tool is running as a background task with task id: 1a2b-3c\nTask Description: sleep 60"
    body = head + (f"Command exited with code {code}.\n\n" if code is not None else "")
    body += "No output from the command." if output == "" else f"Command output:\n{output}"
    if preview:
        body = (head + "The tool's output was truncated due to being too long. You can find the full output in a file at "
                "file:///tmp/x.txt\n\nHere is a preview with the middle of the output truncated:\n" + body)
    return body


class CaptureResultsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = Path(tmp.name)
        self.home = t / "home"
        self.project = t / "work" / "team project"   # a space: percent-encoded in Antigravity's workspace URI
        (self.project / "tools").mkdir(parents=True)
        (self.project / "tools/check.py").write_text("raise ValueError('totals differ')\n")
        (self.project / ".env").write_text("TOKEN=x\n")
        self.private = t / "private"
        self.private.mkdir()
        (self.private / "notes.txt").write_text("mine\n")
        self.dbo = Database(t / "journal.db")
        self.addCleanup(self.dbo.close)
        self.conn = sqlite3.connect(self.dbo.db_path)
        self.addCleanup(self.conn.close)
        for p in (patch.object(ai, "HOME", self.home), patch.object(ai, "harnesses", return_value=[]), patch.dict(os.environ, ON)):
            p.start()
            self.addCleanup(p.stop)
        self.scope = ai.Scope([self.project], {}, "host-t")

    def events(self):
        wj.capture_once(self.conn, {self.project.name}, self.project, time.time(), None, self.scope)
        rows = self.dbo.query_all("SELECT id, harness, metadata_json FROM events WHERE event_type='observed_step' ORDER BY id")
        return [(r["harness"], json.loads(r["metadata_json"]), event_evidence.detail(self.dbo, 1, r["id"])) for r in rows]

    def antigravity(self, records):
        conv = "c0ffee00-0000-4000-8000-0000000000bb"
        append(self.home / ".gemini/antigravity-acp/brain" / conv / ".system_generated/logs/transcript.jsonl", records)
        db = self.home / ".gemini/antigravity-acp/conversations" / f"{conv}.db"
        db.parent.mkdir(parents=True, exist_ok=True)
        uri = "file://" + str(self.project).replace(" ", "%20")
        with sqlite3.connect(db) as c:
            c.execute("CREATE TABLE trajectory_metadata_blob (id TEXT, data BLOB)")
            c.execute("INSERT INTO trajectory_metadata_blob VALUES ('main', ?)", (b"\x0a\x10" + uri.encode() + b"\x12:",))

    @staticmethod
    def call(name, **args):
        if name == "run_command":
            args["CommandLine"] = json.dumps(args["CommandLine"])
        return {"name": name, "args": args}

    def test_antigravity_results_reach_their_own_commands(self):
        check = str(self.project / "tools/check.py")
        self.antigravity([
            {"type": "PLANNER_RESPONSE", "content": "checking", "created_at": stamp(1), "model": "gemini-x", "tool_calls": [
                self.call("run_command", CommandLine="python3 tools/check.py", toolSummary="Run the check"),
                self.call("view_file", AbsolutePath=check),
                self.call("run_command", CommandLine="git status --short", toolSummary="Status")]},
            {"type": "GENERIC", "created_at": stamp(2), "content": result(1, TRACE)},
            {"type": "GENERIC", "created_at": stamp(2), "content": "File Path: `" + check + "`\n1: raise ValueError"},
            {"type": "GENERIC", "created_at": stamp(3), "content": result(0, "")},
            {"type": "PLANNER_RESPONSE", "content": "more", "created_at": stamp(4), "tool_calls": [
                self.call("run_command", CommandLine="ls tools", toolSummary="List"),
                self.call("run_command", CommandLine="sleep 60", toolSummary="Wait")]},
            {"type": "GENERIC", "created_at": stamp(5), "content": result(0, "check.py\n", preview=True)},
            {"type": "GENERIC", "created_at": stamp(5), "content": result(background=True)},
        ])
        rows = self.events()
        by = {m.get("program"): (m, d) for h, m, d in rows if h == "antigravity" and m.get("action") == "shell"}
        self.assertEqual(set(by), {"python3", "git", "ls", "sleep"}, "a workspace URI with %20 still finds the session")
        meta, detail = by["python3"]
        self.assertEqual((detail["exit_code"], detail["command_output"]), (1, TRACE))
        self.assertNotIn("output_reason", meta)
        meta, detail = by["git"]
        self.assertEqual((detail["exit_code"], meta.get("output_reason")), (0, "empty_output"))
        meta, detail = by["ls"]
        self.assertEqual((detail["exit_code"], detail["command_output"]), (0, "check.py"))
        meta, detail = by["sleep"]
        self.assertEqual(meta.get("output_reason"), "not_recorded", "still running: no result to show yet")
        reads = [m for h, m, _ in rows if h == "antigravity" and m.get("action") == "file_read"]
        self.assertEqual([r["files"] for r in reads], [["tools/check.py"]])

    def test_a_script_with_set_e_keeps_its_output_and_printing_the_environment_does_not(self):
        self.antigravity([
            {"type": "PLANNER_RESPONSE", "content": "build", "created_at": stamp(1), "tool_calls": [
                self.call("run_command", CommandLine="set -euo pipefail\nexport MODE=ci\npython3 tools/check.py", toolSummary="Build"),
                self.call("run_command", CommandLine="env | sort", toolSummary="Env")]},
            {"type": "GENERIC", "created_at": stamp(2), "content": result(1, TRACE)},
            {"type": "GENERIC", "created_at": stamp(2), "content": result(0, "TOKEN=abc\nHOME=/x")},
        ])
        shells = [(m, d) for h, m, d in self.events() if m.get("action") == "shell"]
        (build, build_detail), (env, env_detail) = shells
        self.assertEqual(build_detail["command_output"], TRACE)
        self.assertEqual(env.get("output_reason"), "protected")
        self.assertIsNone(env_detail["command_output"])
        for reader in (ai, activity_shipper):
            with self.subTest(reader=reader.__name__):
                for kept in ("set -e", "set -euo pipefail", "export PATH=/opt/bin:$PATH", "env NODE_ENV=test npm test",
                             'sudo -n env "DOCKER_HOST=unix:///run/x.sock" docker ps', "python3 -c 'print(set([1]))'",
                             "echo reset", "npm run env-check", "for f in *; do echo $f; done"):
                    self.assertFalse(reader.protected_command(kept), kept)
                for hidden in ("env", "printenv", "printenv GH_TOKEN", "set", "set | grep KEY", "export", "export -p",
                               "declare -x", "cd x && env", "Get-ChildItem Env:", "gci env:", "cat /proc/1/environ"):
                    self.assertTrue(reader.protected_command(hidden), hidden)

    def test_a_file_the_journal_may_not_share_says_why(self):
        root = str(self.project)
        append(self.home / ".claude/projects/p/c1.jsonl", [
            {"type": "user", "cwd": root, "message": {"role": "user", "content": "go"}},
            {"type": "assistant", "cwd": root, "timestamp": stamp(1), "message": {"model": "claude-x", "content": [
                {"type": "tool_use", "id": "r1", "name": "Read", "input": {"file_path": str(self.private / "notes.txt")}},
                {"type": "tool_use", "id": "r2", "name": "Read", "input": {"file_path": str(self.project / ".env")}},
                {"type": "tool_use", "id": "r3", "name": "Read", "input": {"file_path": str(self.project / "tools/check.py")}},
                {"type": "tool_use", "id": "e1", "name": "Edit", "input": {"file_path": str(self.private / "notes.txt"),
                                                                           "old_string": "a", "new_string": "b"}}]}}])
        steps = [m for h, m, _ in self.events() if h == "claude-code"]
        got = [(m["action"], m.get("files"), m.get("files_reason")) for m in steps]
        self.assertEqual(got, [("file_read", [], "outside_scope"), ("file_read", [], "protected"),
                               ("file_read", ["tools/check.py"], None), ("file_edit", [], "outside_scope")])
        blob = json.dumps(steps)
        self.assertNotIn(str(self.private), blob)
        self.assertNotIn("TOKEN=x", blob)


if __name__ == "__main__":
    unittest.main()
