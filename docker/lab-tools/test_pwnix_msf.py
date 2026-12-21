#!/usr/bin/env python3
"""Unit tests for the pwnix-msf wrapper argv/flag contract.

The wrapper normally runs inside pwnix-lab-tools:local. These tests import the
module and monkeypatch the msfconsole subprocess boundary so they can assert
the exact resource script/argv and fail-closed behavior without a live
Metasploit install. Run with python3 inside the gotool container.
"""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True


def load_wrapper(path):
    spec = importlib.util.spec_from_file_location("pwnix_msf_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def completed(returncode=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


WRAPPER_PATH = os.path.abspath(
    sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
    else os.path.join(os.path.dirname(__file__), "pwnix-msf.py")
)


class MSFWrapperContractTest(unittest.TestCase):
    wrapper_path = WRAPPER_PATH

    def setUp(self):
        self.msf = load_wrapper(self.wrapper_path)

    def run_main(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(sys, "argv", ["pwnix-msf"] + argv), \
                mock.patch.object(self.msf, "base_env", return_value={}), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = 0
            try:
                self.msf.main()
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help_documents_job_teardown_flags(self):
        code, stdout, _ = self.run_main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("--list-jobs", stdout)
        self.assertIn("--kill-jobs", stdout)
        self.assertIn("--module-id", stdout)

    def test_jobs_resource_scripts_are_fixed_allowlisted_commands(self):
        self.assertEqual(self.msf.jobs_resource_script("list"), "jobs -J\nexit\n")
        self.assertEqual(self.msf.jobs_resource_script("kill"), "jobs -K\nexit\n")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                self.msf.jobs_resource_script("shell")
        self.assertEqual(exc.exception.code, 64)

    def test_list_jobs_invokes_msfconsole_with_fixed_resource_and_parses_json(self):
        captured = {}

        def fake_run(args, env, timeout=280):
            captured["args"] = args
            captured["timeout"] = timeout
            rc_path = args[2]
            with open(rc_path, "r", encoding="utf-8") as handle:
                captured["script"] = handle.read()
            return completed(0, b'{"jobs":[],"count":0}\n', b"")

        with mock.patch.object(self.msf, "run_msfconsole", side_effect=fake_run):
            code, stdout, stderr = self.run_main(["--list-jobs"])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(captured["args"][:2], ["-q", "-r"])
        self.assertEqual(captured["timeout"], self.msf.JOBS_TIMEOUT)
        self.assertEqual(captured["script"], "jobs -J\nexit\n")
        payload = json.loads(stdout)
        self.assertEqual(payload["action"], "list_jobs")
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["jobs"], [])
        self.assertEqual(payload["count"], 0)

    def test_list_jobs_accepts_keyed_job_map_and_reports_jobs(self):
        def fake_run(args, env, timeout=280):
            return completed(0, b'{"0":{"name":"exploit","payload":"linux"}}\n', b"")

        with mock.patch.object(self.msf, "run_msfconsole", side_effect=fake_run):
            code, stdout, stderr = self.run_main(["--list-jobs"])
        self.assertEqual(code, 0, stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["jobs"][0]["id"], "0")
        self.assertEqual(payload["jobs"][0]["name"], "exploit")

    def test_list_jobs_fails_closed_on_malformed_or_unsupported_output(self):
        bad_outputs = [
            b"Unknown command: jobs\n",
            b"Jobs\n====\n\nNo active jobs.\n",
            b'{"jobs":"not-a-list"}\n',
            b"",
        ]
        for output in bad_outputs:
            def fake_run(args, env, timeout=280, output=output):
                return completed(64 if not output else 0, output, b"console error")

            with self.subTest(output=output):
                with mock.patch.object(self.msf, "run_msfconsole", side_effect=fake_run):
                    code, stdout, stderr = self.run_main(["--list-jobs"])
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("pwnix-msf:", stderr)

    def test_list_jobs_fails_on_nonzero_exit(self):
        with mock.patch.object(self.msf, "run_msfconsole", return_value=completed(2, b"{}", b"boom")):
            code, stdout, stderr = self.run_main(["--list-jobs"])
        self.assertEqual(code, 70)
        self.assertEqual(stdout, "")
        self.assertIn("list jobs failed with exit 2", stderr)

    def test_kill_jobs_invokes_fixed_kill_resource_and_reports_success(self):
        captured = {}

        def fake_run(args, env, timeout=280):
            captured["args"] = args
            with open(args[2], "r", encoding="utf-8") as handle:
                captured["script"] = handle.read()
            return completed(0, b"[*] Killing all jobs\n", b"")

        with mock.patch.object(self.msf, "run_msfconsole", side_effect=fake_run):
            code, stdout, stderr = self.run_main(["--kill-jobs"])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(captured["args"][:2], ["-q", "-r"])
        self.assertEqual(captured["script"], "jobs -K\nexit\n")
        payload = json.loads(stdout)
        self.assertEqual(payload["action"], "kill_jobs")
        self.assertEqual(payload["status"], "completed")
        self.assertTrue(payload["jobs_killed"])

    def test_kill_jobs_fails_closed_on_nonzero_exit_or_unknown_command(self):
        for result in (
            completed(64, b"", b"unknown command: jobs"),
            completed(0, b"Unknown command: jobs\n", b""),
            completed(0, b"Usage: jobs\n", b""),
            completed(2, b"", b"failed"),
        ):
            with self.subTest(result=result):
                with mock.patch.object(self.msf, "run_msfconsole", return_value=result):
                    code, stdout, stderr = self.run_main(["--kill-jobs"])
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn("pwnix-msf:", stderr)

    def test_job_flags_reject_extra_arguments(self):
        for flag in ("--list-jobs", "--kill-jobs"):
            with self.subTest(flag=flag):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as exc:
                        with mock.patch.object(self.msf, "base_env", return_value={}):
                            self.msf.parse_args([flag, "extra"])
                self.assertEqual(exc.exception.code, 64)

    def test_module_run_still_uses_fixed_resource_behavior(self):
        captured = {}

        def fake_run(args, env, timeout=280):
            captured["args"] = args
            with open(args[2], "r", encoding="utf-8") as handle:
                captured["script"] = handle.read()
            return completed(0, b"scanner complete\n", b"")

        with mock.patch.object(self.msf, "run_msfconsole", side_effect=fake_run):
            code, stdout, stderr = self.run_main([
                "--module-id", "auxiliary/scanner/http/http_version",
                "--target", "10.0.0.5", "--option", "RPORT=8080",
            ])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(captured["args"][:2], ["-q", "-r"])
        self.assertIn("use auxiliary/scanner/http/http_version", captured["script"])
        self.assertIn("set RHOSTS 10.0.0.5", captured["script"])
        self.assertIn("set RPORT 8080", captured["script"])
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["module_id"], "auxiliary/scanner/http/http_version")


if __name__ == "__main__":
    # unittest treats extra argv as test names; consume the wrapper path here.
    sys.argv = [sys.argv[0]]
    unittest.main(verbosity=2)
