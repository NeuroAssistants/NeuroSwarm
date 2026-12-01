"""Live distinguishes recorded evidence, outside scope and disabled capture.

Sanitized fixtures reproduce the shapes of the December 1 incident. They do
not need production credentials, a production database or a Windows machine.
"""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from test_live_ux_and_evidence import bc, HttpClient, SpawnedConsole, ORG_A


class LiveEvidenceReasonsTests(unittest.TestCase):
    CASES = [
        {"tool": "exec_command", "category": "file_read", "program": "cat",
         "files": ["project/LICENSE"], "command_input": "cat LICENSE",
         "command_output": "Example license evidence\n", "exit_code": 0},
        {"tool": "exec_command", "category": "file_read", "program": "head",
         "files": [], "output_reason": "outside_scope", "files_reason": "outside_scope"},
        {"tool": "bash", "category": "shell", "program": "ls", "files": [],
         "output_reason": "capture_disabled"},
    ]

    def test_exact_event_evidence_and_reasons_desktop_and_mobile(self):
        with tempfile.TemporaryDirectory(prefix="ns-live-reasons-") as directory:
            srv = SpawnedConsole(Path(directory))
            self.addCleanup(srv.stop)
            admin = HttpClient(srv.base_url)
            status, _, _ = admin.json("POST", "/api/v1/auth/login",
                                      {"username": ORG_A[0], "password": ORG_A[1]})
            self.assertEqual(status, 200)
            status, _, token = admin.json("POST", "/api/v1/tokens", {"name": "reason-host", "scope": "ingest"})
            self.assertEqual(status, 201)
            steps = [dict(case, label="Evidence acceptance " + case["program"],
                          status="completed", time=datetime.now(timezone.utc).isoformat())
                     for case in self.CASES]
            status, _, result = admin.json("POST", "/api/v1/ingest/activity", {
                "host_id": "reason-host", "activity_enabled": True, "activity_roots": ["/work"],
                "sessions": [{"session_id": "codex:reasons", "harness": "codex",
                              "agent_name": "fixture-agent", "workspace": "/work",
                              "steps": steps, "capture_steps": steps}],
            }, headers={"Authorization": "Bearer " + token["token"]})
            self.assertEqual(status, 200, result)
            status, _, feed = admin.json("GET", "/api/v1/event-feed")
            self.assertEqual(status, 200)
            records = [row for row in feed["records"] if row["source"] == "observed_step"]
            self.assertEqual(len(records), 3)
            by_program = {}
            for row in records:
                status, _, evidence = admin.json("GET", f"/api/v1/events/{row['id']}/evidence")
                self.assertEqual(status, 200)
                by_program[row["details"]["program"]] = (row, evidence)
            browser = bc.Browser(bc.find_browser())
            self.addCleanup(browser.close)
            for width, height in [(1440, 900), (390, 844)]:
                with self.subTest(width=width):
                    page = browser.new_page(width, height)
                    self.addCleanup(page.close)
                    page.goto(srv.base_url + "/")
                    page.settled("#login-form button[type=submit]", 15)
                    page.type("#username", ORG_A[0])
                    page.type("#password", ORG_A[1])
                    page.click("#login-form button[type=submit]")
                    page.wait("!document.querySelector('#app-view').hidden && getComputedStyle(document.querySelector('#app-view')).display !== 'none'")
                    for case in self.CASES:
                        row, evidence = by_program[case["program"]]
                        self.assertEqual(evidence.get("command_output"), case.get("command_output"))
                        self.assertEqual(evidence.get("output_reason"), case.get("output_reason"))
                        self.assertEqual(evidence.get("files", []), case["files"])
                        page.goto(srv.base_url + "/live?" + urlencode({"event": row["key"]}))
                        selector = f'#rows tr[data-key="{row["key"]}"]'
                        page.wait(f"document.querySelector({json.dumps(selector)})?.getAttribute('aria-selected') === 'true'")
                        page.click("#detail-quick [data-act='open-popup']")
                        slot = "document.querySelector('#event-dialog-evidence')"
                        if case.get("command_output"):
                            expected_output = case.get("display_output", case["command_output"])
                            page.wait(f"{slot}?.querySelector('.ev-cmd-out')?.textContent === {json.dumps(expected_output)}", what="the selected event output")
                            self.assertIn(case["files"][0], page.eval(slot + ".textContent"))
                            self.assertIn("cat LICENSE", page.eval(slot + ".textContent"))
                        else:
                            reason = case["output_reason"]
                            page.wait(f"Boolean({slot}?.querySelector('[data-evidence-reason={reason}]'))")
                            self.assertNotIn(self.CASES[0]["command_output"].strip(), page.eval(slot + ".textContent"))
                        page.key("Escape", "Escape", key_code=27)
                        page.click("[data-dtab='files']")
                        if case.get("files"):
                            page.wait("document.querySelector('#files-count')?.textContent === '1'")
                        else:
                            page.wait("document.querySelector('#files-count')?.textContent === '0'")
                            expected = case.get("files_reason", "not_recorded")
                            page.wait(f"document.querySelector('#detail [data-files-reason={expected}]') !== null")
            srv.stop()
