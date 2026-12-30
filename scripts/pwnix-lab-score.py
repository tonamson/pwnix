#!/usr/bin/env python3
"""Pwnix internal lab scorer.

Counts how many OWASP Top 10 categories the harness actually discovered in a
local validation-lab run, against the ground-truth category->app map in
internal/owasplab/labmap.json, and emits a repeatable internal score so
progress can be tracked across runs.

It is offline and read-only: it consumes a report document JSON (the rtd report
export in "json" format) plus labmap.json. It never starts the stack, touches
the DB or recreates rtd/rtw containers.

Granularity is OWASP category (A01..A10): for each mapped category, did the run
produce >=1 qualifying finding? This is the honest signal from the current
finding schema. The Juice Shop /api/Challenges scoreboard (118 challenges) is a
finer future denominator, but harness findings are not reliably tagged to
individual challenge keys, so per-challenge scoring is left as a follow-up.

Usage:
  scripts/pwnix-lab-score.py --report report.json [--app juice-shop|webgoat|wrongsecrets|all]
                             [--labmap PATH] [--history PATH] [--status verified|any]
                             [--json] [--show-history] [--selftest]

Progress tracking: each run appends one JSON line to the history file
(default .superpowers/validation/lab-score-history.jsonl, gitignored).
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys

CAT_RE = re.compile(r"\bA(?:0[1-9]|10)\b")
ALL_CATS = [f"A{i:02d}" for i in range(1, 11)]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LABMAP = os.path.join(ROOT, "internal", "owasplab", "labmap.json")
DEFAULT_HISTORY = os.path.join(ROOT, ".superpowers", "validation", "lab-score-history.jsonl")


def category_app_map(labmap):
    """category_id -> sorted set of apps that map a lab for it."""
    out = {}
    for cat in labmap.get("top10", []):
        cid = (cat.get("id") or "").strip().upper()
        if not cid:
            continue
        apps = sorted({(l.get("app") or "").strip() for l in cat.get("labs", []) if l.get("app")})
        out[cid] = apps
    return out


def target_categories(cat_apps, app):
    """Categories in scope for the chosen app (or all for 'all')."""
    if app in ("all", "", None):
        return [c for c in ALL_CATS if c in cat_apps]
    return [c for c in ALL_CATS if c in cat_apps and app in cat_apps[c]]


def finding_categories(finding):
    """OWASP category tokens attributable to a finding, from Category then Title."""
    cats = set()
    for field in ("category", "title", "report_section"):
        val = finding.get(field)
        if isinstance(val, str):
            cats.update(m.group(0).upper() for m in CAT_RE.finditer(val))
    return cats


def score_report(findings, targets, status="verified"):
    """Return (per_cat, found_count, total, unattributed) for the target categories."""
    want_status = status.lower()
    per_cat = {c: 0 for c in targets}
    unattributed = 0
    for f in findings:
        vs = (f.get("verification_status") or "").strip().lower()
        if vs == "rejected":
            continue
        if want_status == "verified" and vs != "verified":
            continue
        cats = finding_categories(f) & set(targets)
        if not cats:
            unattributed += 1
            continue
        for c in cats:
            per_cat[c] += 1
    found = sum(1 for c in targets if per_cat[c] > 0)
    return per_cat, found, len(targets), unattributed


def git_commit():
    try:
        return subprocess.check_output(
            ["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return ""


def load_findings(report_path):
    with open(report_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or "findings" not in doc:
        raise SystemExit(
            f"pwnix-lab-score: {report_path} is not a report document JSON "
            "(no 'findings' key). Export a run with format=json.")
    return doc


def run_score(args):
    with open(args.labmap, "r", encoding="utf-8") as fh:
        labmap = json.load(fh)
    cat_apps = category_app_map(labmap)
    targets = target_categories(cat_apps, args.app)
    if not targets:
        raise SystemExit(f"pwnix-lab-score: no categories map to app {args.app!r}")

    doc = load_findings(args.report)
    findings = doc.get("findings", [])
    per_cat, found, total, unattributed = score_report(findings, targets, args.status)
    pct = round(100.0 * found / total, 1) if total else 0.0

    record = {
        "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "app": args.app,
        "status_filter": args.status,
        "commit": git_commit(),
        "run_id": doc.get("run_id", ""),
        "engagement_id": doc.get("engagement_id", ""),
        "found": found,
        "total": total,
        "score_pct": pct,
        "findings_total": len(findings),
        "unattributed": unattributed,
        "per_category": {c: per_cat[c] for c in targets},
        "report": os.path.relpath(args.report, ROOT) if args.report.startswith(ROOT) else args.report,
    }

    if args.history:
        os.makedirs(os.path.dirname(args.history), exist_ok=True)
        with open(args.history, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    if args.json:
        print(json.dumps(record, ensure_ascii=False, indent=2))
    else:
        print_summary(record, targets, per_cat, cat_apps, args.app)
    return record


def print_summary(rec, targets, per_cat, cat_apps, app):
    print(f"Pwnix lab score — app={app} status={rec['status_filter']} commit={rec['commit'] or '?'}")
    if rec["run_id"]:
        print(f"  run={rec['run_id']} engagement={rec['engagement_id']}")
    print(f"  ĐIỂM NỘI BỘ: {rec['found']}/{rec['total']} categories = {rec['score_pct']}%")
    print(f"  findings: {rec['findings_total']} total, {rec['unattributed']} không gắn được category")
    print("  Category    hit  #findings  apps")
    for c in targets:
        hit = "✓" if per_cat[c] > 0 else "·"
        print(f"    {c}        {hit}    {per_cat[c]:>3}       {','.join(cat_apps.get(c, []))}")


def show_history(path):
    if not os.path.exists(path):
        print(f"(chưa có lịch sử tại {path})")
        return
    print(f"Lịch sử điểm ({path}):")
    print("  ts                    app          found/total  score   commit")
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            print(f"  {r['ts']}  {r['app']:<11}  {r['found']}/{r['total']:<9}  "
                  f"{r['score_pct']:>5}%  {r.get('commit', '')}")


def selftest():
    cat_apps = {"A01": ["juice-shop", "webgoat"], "A03": ["juice-shop"], "A05": ["juice-shop", "webgoat"]}
    assert target_categories(cat_apps, "all") == ["A01", "A03", "A05"]
    assert target_categories(cat_apps, "webgoat") == ["A01", "A05"]
    findings = [
        {"category": "A03 Injection", "verification_status": "verified"},
        {"category": "A03", "verification_status": "verified"},        # same cat, counts findings not dedup cat
        {"title": "A01 broken access", "verification_status": "verified"},
        {"category": "A05", "verification_status": "unverified"},       # excluded under verified filter
        {"category": "A05", "verification_status": "rejected"},         # always excluded
        {"category": "nope", "verification_status": "verified"},        # unattributed
    ]
    targets = ["A01", "A03", "A05"]
    per_cat, found, total, unattr = score_report(findings, targets, "verified")
    assert per_cat == {"A01": 1, "A03": 2, "A05": 0}, per_cat
    assert (found, total, unattr) == (2, 3, 1), (found, total, unattr)
    # status=any includes unverified
    per_cat2, found2, _, _ = score_report(findings, targets, "any")
    assert per_cat2["A05"] == 1 and found2 == 3, (per_cat2, found2)
    print("selftest OK")


def main(argv=None):
    p = argparse.ArgumentParser(description="Pwnix internal lab scorer (OWASP category found/total).")
    p.add_argument("--report", help="report document JSON (rtd export format=json)")
    p.add_argument("--app", default="all", help="juice-shop|webgoat|wrongsecrets|all (default all)")
    p.add_argument("--labmap", default=DEFAULT_LABMAP)
    p.add_argument("--history", default=DEFAULT_HISTORY, help="append-only JSONL; '' to disable")
    p.add_argument("--status", default="verified", choices=["verified", "any"],
                   help="which findings count: verified only (default) or any non-rejected")
    p.add_argument("--json", action="store_true")
    p.add_argument("--show-history", action="store_true")
    p.add_argument("--selftest", action="store_true")
    args = p.parse_args(argv)

    if args.selftest:
        selftest()
        return 0
    if args.show_history:
        show_history(args.history)
        return 0
    if not args.report:
        p.error("--report is required (or use --show-history/--selftest)")
    run_score(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
