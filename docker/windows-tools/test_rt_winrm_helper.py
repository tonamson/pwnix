#!/usr/bin/env python3
"""Docker-python tests for the U3 WinRM helper transport (fake pywinrm boundary)."""
import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


HERE = Path(__file__).resolve().parent
loader = importlib.machinery.SourceFileLoader("rt_winrm_helper_test", str(HERE / "rt-winrm-helper"))
spec = importlib.util.spec_from_loader("rt_winrm_helper_test", loader)
HELPER = importlib.util.module_from_spec(spec)
loader.exec_module(HELPER)


class FakeResponse:
    def __init__(self, stdout=b"", stderr=b"", status=0):
        self.status_code = status
        self.std_out = stdout
        self.std_err = stderr


class FakeSession:
    def __init__(self, expected_sha):
        self.expected_sha = expected_sha
        self.scripts = []
        self.uploads = []

    def run_ps(self, script):
        self.scripts.append(script)
        if "Get-FileHash" in script:
            return FakeResponse(self.expected_sha.encode())
        if "[IO.File]::WriteAllBytes" in script or "[IO.File]::Open" in script:
            self.uploads.append(script)
            return FakeResponse()
        if "ToBase64String" in script and "ReadAllBytes" in script:
            return FakeResponse(base64.b64encode(b"collected-output"))
        if "Remove-Item -LiteralPath" in script:
            return FakeResponse()
        if "& $exe @decoded" in script:
            return FakeResponse(b"Rubeus output\n")
        return FakeResponse()


class HelperTests(unittest.TestCase):
    def test_validate_request_and_path_guards(self):
        tool = b"fake-rubeus"
        sha = hashlib.sha256(tool).hexdigest()
        req = {
            "host": "172.32.0.10", "port": 5985, "action": "asktgt",
            "username": "labuser", "domain": "LAB",
            "timeout_ms": 30000, "max_output_bytes": 4096,
            "binary_name": "Rubeus.exe", "binary_sha256": sha,
            "command": ["Rubeus.exe", "asktgt", "/domain:corp.example"],
            "input_files": {"notes/input.txt": base64.b64encode(b"input").decode()},
            "download_paths": ["output.txt"],
        }
        parsed = HELPER.validate_request(req)
        self.assertEqual(parsed["host"], "172.32.0.10")
        self.assertEqual(list(parsed["inputs"]), ["notes/input.txt"])
        for bad in (
            dict(req, port=5986),
            dict(req, binary_sha256="short"),
            dict(req, input_files={"../escape": base64.b64encode(b"x").decode()}),
            dict(req, download_paths=["/abs/file"]),
            dict(req, command=["Rubeus.exe", "a\nb"]),
            dict(req, host="bad host"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    HELPER.validate_request(bad)

    def test_main_executes_upload_command_download_and_cleanup(self):
        tool = b"fake-rubeus"
        sha = hashlib.sha256(tool).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "tools"
            bindir = root / sha
            bindir.mkdir(parents=True)
            (bindir / "Rubeus.exe").write_bytes(tool)
            cred = Path(td) / "cred"
            cred.write_text("Sup3rS3cret!")
            request = {
                "host": "172.32.0.10", "port": 5985, "action": "asktgt",
                "username": "labuser", "domain": "LAB", "timeout_ms": 30000,
                "max_output_bytes": 4096, "binary_name": "Rubeus.exe",
                "binary_sha256": sha,
                "command": ["Rubeus.exe", "asktgt", "/domain:corp.example"],
                "input_files": {"notes/input.txt": base64.b64encode(b"input").decode()},
                "download_paths": ["output.txt"],
            }
            req_b64 = base64.b64encode(json.dumps(request).encode()).decode()
            fake_session = FakeSession(sha)
            buf = io.StringIO()
            with mock.patch.object(HELPER, "TOOL_ROOT", str(root)), \
                    mock.patch.object(HELPER, "make_session", return_value=fake_session), \
                    mock.patch.object(sys, "argv", ["rt-winrm-helper", "--request-b64", req_b64, "--credential-file", str(cred)]), \
                    redirect_stdout(buf):
                rc = HELPER.main()
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["exit_code"], 0)
            self.assertTrue(payload["cleanup_verified"])
            self.assertIn("Rubeus output", payload["stdout"])
            self.assertEqual(base64.b64decode(payload["files"]["output.txt"]), b"collected-output")
            joined = "\n".join(fake_session.scripts)
            self.assertIn("Get-FileHash", joined)
            self.assertIn("& $exe @decoded", joined)
            self.assertIn("Remove-Item -LiteralPath", joined)
            self.assertIn("Test-Path -LiteralPath", joined)
            self.assertGreaterEqual(len(fake_session.uploads), 2, "tool binary + input file uploads expected")
            self.assertNotIn("requires the verified pwnix-lab-wine image", HERE.joinpath("rt-winrm-helper").read_text())

    def test_missing_pinned_binary_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            cred = Path(td) / "cred"
            cred.write_text("pw")
            request = {
                "host": "172.32.0.10", "port": 5985, "action": "asktgt",
                "username": "labuser", "timeout_ms": 30000,
                "binary_name": "Rubeus.exe", "binary_sha256": "a" * 64,
                "command": ["Rubeus.exe", "asktgt"],
            }
            req_b64 = base64.b64encode(json.dumps(request).encode()).decode()
            with mock.patch.object(HELPER, "TOOL_ROOT", str(Path(td) / "empty")), \
                    mock.patch.object(HELPER, "make_session", return_value=FakeSession("a" * 64)), \
                    mock.patch.object(sys, "argv", ["rt-winrm-helper", "--request-b64", req_b64, "--credential-file", str(cred)]):
                with self.assertRaises(SystemExit) as cm:
                    HELPER.main()
                self.assertEqual(cm.exception.code, 68)


if __name__ == "__main__":
    unittest.main()
