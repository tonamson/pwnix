#!/opt/venv/bin/python3
"""Fixed-argv wrapper around pinned BloodHound.py 1.9.0 output collection.

BloodHound.py 1.9.0 treats -op as a filename prefix (not a directory),
writes timestamped files such as /work/out/bh_<YYYYMMDDHHMMSS>_users.json,
and its --zip mode only zips files found in the current working directory
whose names start with the absolute prefix, producing an empty archive.

This wrapper keeps the fixed manifest argv, strips upstream --zip handling,
and normalizes completed outputs to the exact paths collected by sandbox:
  - zip=false: /work/out/bh/<kind>.json
  - zip=true:  /work/out/bh.zip with <kind>.json members
All arguments are passed to the pinned binary as an argv list (never a shell).
"""

import os
import re
import subprocess
import sys
import zipfile

REAL_BINARY = "/opt/venv/bin/bloodhound-python"
OUT_DIR = "/work/out"
PREFIX = "/work/out/bh"
KINDS_DEFAULT = ("users", "groups", "computers", "domains")
KINDS_ALL = KINDS_DEFAULT + ("gpos", "ous", "containers")
OUTPUT_FILE_RE = re.compile(r"^bh_\d{14}_([a-z]+)(_\d{2})?\.json$")


class WrapperError(Exception):
    pass


def parse_args(argv):
    real_args = []
    want_zip = False
    collection = None
    prefix_count = 0
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--zip":
            if want_zip:
                raise WrapperError("duplicate --zip")
            want_zip = True
            i += 1
            continue
        if arg in ("-op", "--outputprefix"):
            if i + 1 >= len(argv) or argv[i + 1] != PREFIX:
                raise WrapperError("output prefix must be /work/out/bh")
            prefix_count += 1
            real_args.extend([arg, argv[i + 1]])
            i += 2
            continue
        if arg.startswith("-op=") or arg.startswith("--outputprefix="):
            raise WrapperError("output prefix must use separate -op value arguments")
        if arg in ("-c", "--collectionmethod"):
            if collection is not None:
                raise WrapperError("duplicate collection method")
            if i + 1 >= len(argv) or argv[i + 1] not in ("Default", "All"):
                raise WrapperError("collection method must be Default or All")
            collection = argv[i + 1]
            real_args.extend([arg, collection])
            i += 2
            continue
        if arg.startswith("-c=") or arg.startswith("--collectionmethod="):
            raise WrapperError("collection method must use separate -c value arguments")
        real_args.append(arg)
        i += 1
    if prefix_count != 1:
        raise WrapperError("exactly one -op /work/out/bh prefix is required")
    if collection is None:
        raise WrapperError("collection method is required")
    return real_args, want_zip, collection


def normalize_outputs(out_dir, kinds, want_zip):
    by_kind = {}
    rotated = []
    for name in sorted(os.listdir(out_dir)):
        match = OUTPUT_FILE_RE.match(name)
        if not match:
            continue
        kind = match.group(1)
        if match.group(2):
            rotated.append(name)
            continue
        if kind in kinds:
            by_kind.setdefault(kind, []).append(name)
    if rotated:
        raise WrapperError("rotated bloodhound output files are not supported")
    missing = [kind for kind in kinds if len(by_kind.get(kind, [])) != 1]
    if missing:
        raise WrapperError(
            "missing or duplicate bloodhound outputs: " + ",".join(missing)
        )
    if want_zip:
        zip_path = os.path.join(out_dir, "bh.zip")
        if os.path.exists(zip_path) or os.path.islink(zip_path):
            raise WrapperError("refusing to overwrite existing /work/out/bh.zip")
        tmp_path = zip_path + ".tmp"
        try:
            with zipfile.ZipFile(
                tmp_path, "w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                for kind in kinds:
                    src = os.path.join(out_dir, by_kind[kind][0])
                    archive.write(src, arcname=kind + ".json")
            os.replace(tmp_path, zip_path)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise
        for kind in kinds:
            os.unlink(os.path.join(out_dir, by_kind[kind][0]))
        return
    dest_dir = os.path.join(out_dir, "bh")
    os.makedirs(dest_dir, exist_ok=True)
    for kind in kinds:
        dest = os.path.join(dest_dir, kind + ".json")
        if os.path.exists(dest) or os.path.islink(dest):
            raise WrapperError(
                "refusing to overwrite existing /work/out/bh/" + kind + ".json"
            )
        os.replace(os.path.join(out_dir, by_kind[kind][0]), dest)


def main(argv):
    try:
        real_args, want_zip, collection = parse_args(argv)
    except WrapperError as exc:
        sys.stderr.write("bloodhound-collect: " + str(exc) + "\n")
        return 2
    kinds = KINDS_ALL if collection == "All" else KINDS_DEFAULT
    try:
        os.makedirs(OUT_DIR, exist_ok=True)
    except OSError:
        sys.stderr.write("bloodhound-collect: cannot create output directory\n")
        return 1
    completed = subprocess.run([REAL_BINARY] + real_args)
    if completed.returncode != 0:
        if completed.returncode < 0:
            return 128 + (-completed.returncode)
        return completed.returncode
    try:
        normalize_outputs(OUT_DIR, kinds, want_zip)
    except (WrapperError, OSError) as exc:
        sys.stderr.write("bloodhound-collect: normalize failed: " + str(exc) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
