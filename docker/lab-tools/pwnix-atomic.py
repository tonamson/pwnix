#!/usr/bin/env python3
"""Strict runner for the curated Atomic Red Team subset pinned to a YAML commit.

The allowlist below maps technique IDs to exact atomic test GUIDs in the
pinned redcanaryco/atomic-red-team commit. Only the shell executor command from
that pinned test entry is run; model input cannot supply commands, flags or
input-argument overrides.
"""
import json
import os
import subprocess
import sys

PINNED_COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
ATOMIC_ROOT = "/opt/atomic-red-team"

# technique_id -> (atomic test GUID, display name, expected executor)
ALLOWLIST = {
    "T1016": ("c141bbdb-7fca-4254-9fd6-f47e79447e17", "System Network Configuration Discovery", "sh"),
    "T1033": ("2a9b677d-a230-44f4-ad86-782df1ef108c", "System Owner/User Discovery", "sh"),
    "T1049": ("9ae28d3f-190f-4fa0-b023-c7bd3e0eabf2", "System Network Connections Discovery", "sh"),
    "T1057": ("4ff64f0b-aaf2-4866-b39d-38d9791407cc", "Process Discovery - ps", "sh"),
    "T1082": ("486e88ea-4f56-470f-9b57-3f4d73f39133", "Hostname Discovery", "sh"),
    "T1083": ("361fe49d-0c19-46ec-a483-ccb92d38e88e", "Identifying Network Shares - Linux", "sh"),
}

USAGE = "usage: pwnix-atomic --technique-id <ID> --target-profile linux"


def fail(message, code=64):
    print("pwnix-atomic: " + message, file=sys.stderr)
    sys.exit(code)


def parse_args(argv):
    if argv == ["--version"]:
        print("pwnix-atomic 1.0 atomic-red-team=" + PINNED_COMMIT)
        sys.exit(0)
    if argv in (["--help"], ["-h"]):
        print(USAGE)
        sys.exit(0)
    if len(argv) != 4 or argv[0] != "--technique-id" or argv[2] != "--target-profile":
        fail("invalid arguments; " + USAGE)
    technique_id, profile = argv[1], argv[3]
    if technique_id not in ALLOWLIST:
        fail("technique_id is not in the curated pinned allowlist")
    if profile != "linux":
        fail("target profile is unavailable in the linux runner image")
    return technique_id, profile


def default_arguments(test):
    values = {}
    raw = test.get("input_arguments") or {}
    if not isinstance(raw, dict):
        return values
    for name, spec in raw.items():
        if not isinstance(spec, dict):
            continue
        value = spec.get("default")
        if value is None:
            continue
        if isinstance(value, bool):
            values[name] = "true" if value else "false"
        elif isinstance(value, (str, int, float)):
            values[name] = str(value)
    return values


def render_command(template, values):
    command = template
    for name, value in values.items():
        command = command.replace("#{" + name + "}", value)
    if "#{" in command:
        fail("pinned technique requires unsupported input argument substitution")
    return command


def main():
    technique_id, profile = parse_args(sys.argv[1:])
    try:
        import yaml
    except Exception:
        fail("PyYAML is unavailable", 70)
    guid, name, expected_executor = ALLOWLIST[technique_id]
    yaml_path = os.path.join(ATOMIC_ROOT, "atomics", technique_id, technique_id + ".yaml")
    try:
        with open(yaml_path, "r", encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
    except Exception:
        fail("pinned technique YAML is unavailable", 70)
    tests = document.get("atomic_tests") if isinstance(document, dict) else None
    if not isinstance(tests, list):
        fail("pinned technique YAML is malformed", 70)
    selected = None
    for test in tests:
        if isinstance(test, dict) and test.get("auto_generated_guid") == guid:
            selected = test
            break
    if selected is None:
        fail("pinned atomic test GUID not found in YAML", 70)
    platforms = selected.get("supported_platforms") or []
    if "linux" not in platforms:
        fail("pinned atomic test does not support linux", 70)
    executor = selected.get("executor") or {}
    if not isinstance(executor, dict):
        fail("pinned atomic executor is malformed", 70)
    if executor.get("name") != expected_executor:
        fail("pinned atomic executor does not match allowlist", 70)
    template = executor.get("command")
    if not isinstance(template, str) or not template.strip():
        fail("pinned atomic command is empty", 70)
    command = render_command(template, default_arguments(selected))
    shell = "/bin/sh" if expected_executor == "sh" else "/bin/bash"
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C",
    }
    try:
        completed = subprocess.run(
            [shell, "-c", command],
            capture_output=True,
            timeout=240,
            env=env,
            cwd="/work",
            check=False,
        )
        exit_code = completed.returncode
        stdout = completed.stdout[:131072]
        stderr = completed.stderr[:65536]
    except subprocess.TimeoutExpired:
        exit_code = 124
        stdout = b""
        stderr = b"atomic test timed out"
    except Exception:
        fail("failed to execute pinned atomic command", 70)
    evidence = []
    for raw in (stdout, stderr):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                evidence.append(line[:512])
            if len(evidence) >= 100:
                break
        if len(evidence) >= 100:
            break
    result = {
        "tool": "atomic-json",
        "technique_id": technique_id,
        "target_profile": profile,
        "test_guid": guid,
        "name": name,
        "status": "completed" if exit_code == 0 else "failed",
        "exit_code": exit_code,
        "actions": ["execute"],
        "summary": {
            "technique_id": technique_id,
            "target_profile": profile,
            "test_guid": guid,
            "exit_code": exit_code,
        },
        "evidence": evidence,
        "redacted": False,
    }
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
