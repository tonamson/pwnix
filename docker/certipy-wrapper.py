#!/opt/venv/bin/python3
"""Output-path wrapper around pinned Certipy 5.1.0.

Certipy 5.1.0's file writer replaces "/" (and "\\", ":") with "_" in output
paths, so the fixed `find ... -output /work/out/certipy` argument would write
/work/_work_out_certipy_Certipy.json instead of the collected path
/work/out/certipy_Certipy.json. This wrapper rewrites only that exact fixed
argument to the relative prefix "certipy" and runs the pinned binary with cwd
/work/out, producing /work/out/certipy_Certipy.json. Arguments are passed as
an argv list (never a shell); other invocations pass through unchanged.
"""

import os
import subprocess
import sys

REAL_BINARY = "/opt/venv/bin/certipy-real"
OUT_DIR = "/work/out"
FIXED_OUTPUT = "/work/out/certipy"
RELATIVE_OUTPUT = "certipy"


def rewrite_args(argv):
    rewritten = []
    changed = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "-output":
            if i + 1 >= len(argv):
                rewritten.append(arg)
                i += 1
                continue
            value = argv[i + 1]
            if value == FIXED_OUTPUT:
                rewritten.extend(["-output", RELATIVE_OUTPUT])
                changed = True
            else:
                rewritten.extend([arg, value])
            i += 2
            continue
        if arg == "-output=" + FIXED_OUTPUT:
            rewritten.append("-output=" + RELATIVE_OUTPUT)
            changed = True
            i += 1
            continue
        rewritten.append(arg)
        i += 1
    return rewritten, changed


def main(argv):
    real_args, changed = rewrite_args(argv)
    cwd = None
    if changed:
        try:
            os.makedirs(OUT_DIR, exist_ok=True)
        except OSError:
            sys.stderr.write("certipy-wrapper: cannot create output directory\n")
            return 1
        cwd = OUT_DIR
    completed = subprocess.run([REAL_BINARY] + real_args, cwd=cwd)
    if completed.returncode < 0:
        return 128 + (-completed.returncode)
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
