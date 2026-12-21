#!/usr/bin/env python3
"""Fetch and verify pinned Windows-native lab tool binaries at image build."""
import hashlib
import os
import shutil
import sys
import urllib.request
import zipfile

TOOLS = [
    {
        "tool": "rubeus",
        "binary": "Rubeus.exe",
        "sha256": "aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1",
        "url": "https://raw.githubusercontent.com/Flangvik/SharpCollection/a6c080806ee75bc79ad9fb89e93c17a8392c8daf/NetFramework_4.7_Any/Rubeus.exe",
        "archive_sha256": None,
        "member": None,
    },
    {
        "tool": "mimikatz",
        "binary": "Mimikatz.exe",
        "sha256": "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1",
        "url": "https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip",
        "archive_sha256": "7accd179e8a6b2fc907e7e8d087c52a7f48084852724b03d25bebcada1acbca5",
        "member": "x64/mimikatz.exe",
    },
    {
        "tool": "sharphound",
        "binary": "SharpHound.exe",
        "sha256": "5bf434555c0a7ab718f1e30f8cdf7c6754faa7d67df7a36fe7df688663d11475",
        "url": "https://github.com/SpecterOps/SharpHound/releases/download/v2.18.0/SharpHound_v2.18.0_windows_x86.zip",
        "archive_sha256": "e2338709ee9d4b11c17ae965dfec121a97927c4510b0a32f7a48e5b0a082c169",
        "member": "SharpHound.exe",
    },
]
ROOT = "/opt/rt-windows-tools"
STAGED = sys.argv[1] if len(sys.argv) > 1 else "/tmp/staged"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_staged_checksums():
    checksums = {}
    path = os.path.join(STAGED, "checksums.txt")
    if not os.path.isfile(path):
        return checksums
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 2 or len(parts[0]) != 64:
                raise SystemExit("invalid staged checksums.txt line")
            checksums[parts[1].lstrip("*")] = parts[0].lower()
    return checksums


def download(url):
    os.makedirs("/tmp/windows-tools-dl", exist_ok=True)
    target = os.path.join("/tmp/windows-tools-dl", hashlib.sha256(url.encode()).hexdigest())
    with urllib.request.urlopen(url, timeout=120) as response, open(target, "wb") as out:
        shutil.copyfileobj(response, out)
    return target


def install(data, binary, expected):
    actual = sha256_bytes(data)
    if actual != expected:
        raise SystemExit("binary checksum mismatch for " + binary)
    dest_dir = os.path.join(ROOT, expected)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, binary)
    with open(dest, "wb") as handle:
        handle.write(data)
    os.chmod(dest, 0o644)
    return {"tool": binary.lower(), "binary": binary, "sha256": expected, "path": os.path.join(expected, binary)}


def main():
    staged = read_staged_checksums()
    manifest = []
    for spec in TOOLS:
        staged_path = os.path.join(STAGED, spec["binary"])
        if os.path.isfile(staged_path):
            with open(staged_path, "rb") as handle:
                data = handle.read()
            expected = staged.get(spec["binary"], "")
            if not expected or expected != spec["sha256"]:
                raise SystemExit("staged " + spec["binary"] + " must match the pinned checksum in checksums.txt and DefaultWindowsToolSpecs")
            manifest.append(install(data, spec["binary"], expected))
            continue
        path = download(spec["url"])
        with open(path, "rb") as handle:
            raw = handle.read()
        if spec["archive_sha256"] is not None:
            if sha256_bytes(raw) != spec["archive_sha256"]:
                raise SystemExit("archive checksum mismatch for " + spec["binary"])
            with zipfile.ZipFile(path) as zf:
                try:
                    data = zf.read(spec["member"])
                except KeyError:
                    raise SystemExit("required member missing from archive for " + spec["binary"])
        else:
            data = raw
        manifest.append(install(data, spec["binary"], spec["sha256"]))
    os.makedirs(ROOT, exist_ok=True)
    import json
    with open(os.path.join(ROOT, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump({"tools": manifest}, handle, indent=2, sort_keys=True)
    shutil.rmtree("/tmp/windows-tools-dl", ignore_errors=True)


if __name__ == "__main__":
    main()
