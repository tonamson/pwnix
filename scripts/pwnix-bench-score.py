#!/usr/bin/env python3
"""Pwnix benchmark scorer — bug-level ground-truth scoring.

Scores a harness run against a per-lab ground-truth bug catalogue (known
vulnerabilities, each weighted by severity), so progress can be benchmarked
across engine upgrades: "found X/Y bugs, Z/Total points".

Offline and read-only: consumes a report document JSON (rtd export format=json)
plus a ground-truth file. Never starts the stack or touches rtd/rtw.

Ground-truth file (benchmark/labs/<lab>.json; .yaml also read when PyYAML is
installed — same schema):

    {
      "lab": "dvwa", "title": "DVWA", "version": "...", "target": "http://127.0.0.1:8080",
      "bugs": [
        {"id":"dvwa-sqli","title":"SQL Injection","owasp":"A03","cwe":"CWE-89",
         "severity":"critical","points":10,
         "match":{"owasp":"A03","asset_contains":"/vulnerabilities/sqli",
                  "keywords":["sql injection","sqli"]}}
      ]
    }

A bug is "found" when >=1 VERIFIED finding satisfies every constraint present in
its match block (owasp token, asset_contains substring, any keyword in
title/summary, any cwe). Points default from severity
(critical 10/high 7/medium 4/low 2/info 1); per-bug "points" overrides.

Usage:
  scripts/pwnix-bench-score.py --report report.json --truth benchmark/labs/dvwa.json
                               [--status verified|any] [--json] [--history PATH]
                               [--show-history] [--selftest]
"""
import argparse
import datetime
import json
import os
import subprocess
import sys

CAT_TOKENS = {f"A{i:02d}" for i in range(1, 11)}
SEVERITY_POINTS = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1, "informational": 1}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_HISTORY = os.path.join(ROOT, ".superpowers", "validation", "bench-score-history.jsonl")


def load_truth(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml  # optional; JSON is the zero-dep default
        except ImportError:
            raise SystemExit(f"pwnix-bench-score: {path} is YAML but PyYAML is not installed; "
                             "use a .json ground-truth or `pip install pyyaml`")
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or "bugs" not in data:
        raise SystemExit(f"pwnix-bench-score: {path} is not a ground-truth file (no 'bugs')")
    return data


def load_findings(path):
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or "findings" not in doc:
        raise SystemExit(f"pwnix-bench-score: {path} is not a report document JSON (no 'findings')")
    return doc


def bug_points(bug):
    if isinstance(bug.get("points"), (int, float)):
        return float(bug["points"])
    return float(SEVERITY_POINTS.get(str(bug.get("severity", "")).lower(), 0))


def finding_text(f):
    return " ".join(str(f.get(k, "")) for k in ("title", "summary", "category", "report_section")).lower()


def finding_owasp(f):
    toks = set()
    blob = " ".join(str(f.get(k, "")) for k in ("category", "title", "report_section")).upper()
    for t in CAT_TOKENS:
        if t in blob:
            toks.add(t)
    return toks


def finding_matches(f, m):
    """True if finding f satisfies every constraint present in match block m."""
    want_owasp = str(m.get("owasp", "")).strip().upper()
    if want_owasp and want_owasp not in finding_owasp(f):
        return False
    asset_sub = str(m.get("asset_contains", "")).strip().lower()
    if asset_sub:
        assets = " ".join(str(a) for a in f.get("affected_assets", []) or []).lower()
        if asset_sub not in assets and asset_sub not in finding_text(f):
            return False
    kws = [str(k).lower() for k in m.get("keywords", []) if str(k).strip()]
    if kws:
        blob = finding_text(f)
        if not any(k in blob for k in kws):
            return False
    cwe = str(m.get("cwe", "")).strip().upper()
    if cwe:
        fcwes = " ".join(str(c) for c in f.get("cwe_ids", []) or []).upper()
        if cwe not in fcwes:
            return False
    return True


def score(truth, findings, status="verified"):
    want = status.lower()
    usable = []
    for f in findings:
        vs = str(f.get("verification_status", "")).strip().lower()
        if vs == "rejected":
            continue
        if want == "verified" and vs != "verified":
            continue
        usable.append(f)

    results = []
    for bug in truth.get("bugs", []):
        m = bug.get("match", {}) or {}
        hit = any(finding_matches(f, m) for f in usable)
        results.append({
            "id": bug.get("id", ""), "title": bug.get("title", ""),
            "owasp": str(bug.get("owasp", "")).upper(), "severity": str(bug.get("severity", "")).lower(),
            "points": bug_points(bug), "found": hit,
        })
    return results


def summarize(truth, results, status):
    total_bugs = len(results)
    found_bugs = sum(1 for r in results if r["found"])
    total_pts = sum(r["points"] for r in results)
    got_pts = sum(r["points"] for r in results if r["found"])
    by_sev, by_owasp = {}, {}
    for r in results:
        s = r["severity"] or "?"
        o = r["owasp"] or "?"
        by_sev.setdefault(s, [0, 0]);  by_sev[s][1] += 1;  by_sev[s][0] += 1 if r["found"] else 0
        by_owasp.setdefault(o, [0, 0]); by_owasp[o][1] += 1; by_owasp[o][0] += 1 if r["found"] else 0
    return {
        "lab": truth.get("lab", ""), "title": truth.get("title", ""),
        "status_filter": status,
        "found_bugs": found_bugs, "total_bugs": total_bugs,
        "points": round(got_pts, 1), "total_points": round(total_pts, 1),
        "score_pct": round(100.0 * got_pts / total_pts, 1) if total_pts else 0.0,
        "by_severity": {k: {"found": v[0], "total": v[1]} for k, v in sorted(by_sev.items())},
        "by_owasp": {k: {"found": v[0], "total": v[1]} for k, v in sorted(by_owasp.items())},
    }


def git_commit():
    try:
        return subprocess.check_output(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                                       stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return ""


def print_report(s, results):
    print(f"Pwnix benchmark — {s['title'] or s['lab']}  (status={s['status_filter']})")
    print(f"  ĐIỂM: {s['points']}/{s['total_points']} điểm = {s['score_pct']}%   "
          f"| bug tìm được: {s['found_bugs']}/{s['total_bugs']}")
    sev_order = ["critical", "high", "medium", "low", "info"]
    print("  Theo severity: " + "  ".join(
        f"{k}:{s['by_severity'][k]['found']}/{s['by_severity'][k]['total']}"
        for k in sev_order if k in s["by_severity"]))
    print("  Theo OWASP:    " + "  ".join(
        f"{k}:{v['found']}/{v['total']}" for k, v in s["by_owasp"].items()))
    print("  Chi tiết bug:")
    for r in results:
        mark = "✓" if r["found"] else "·"
        print(f"    {mark} [{r['severity'][:4]:<4}] {r['owasp']:<3} {r['id']:<22} {r['title']}")


def show_history(path):
    if not os.path.exists(path):
        print(f"(chưa có lịch sử tại {path})"); return
    print(f"Lịch sử benchmark ({path}):")
    print("  ts                    lab          bugs       điểm         commit")
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            print(f"  {r['ts']}  {r['lab']:<11}  {r['found_bugs']}/{r['total_bugs']:<7}  "
                  f"{r['points']}/{r['total_points']:<7} {r.get('score_pct')}%  {r.get('commit','')}")


def run(args):
    truth = load_truth(args.truth)
    doc = load_findings(args.report)
    results = score(truth, doc.get("findings", []), args.status)
    s = summarize(truth, results, args.status)
    rec = dict(s)
    rec.update({
        "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": git_commit(), "run_id": doc.get("run_id", ""),
        "report": os.path.relpath(args.report, ROOT) if args.report.startswith(ROOT) else args.report,
    })
    rec.pop("by_severity", None); rec.pop("by_owasp", None)  # keep history lines compact
    if args.history:
        os.makedirs(os.path.dirname(args.history), exist_ok=True)
        with open(args.history, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if args.json:
        full = dict(s); full.update({"run_id": doc.get("run_id", ""), "commit": git_commit(), "bugs": results})
        print(json.dumps(full, ensure_ascii=False, indent=2))
    else:
        print_report(s, results)


def selftest():
    truth = {"lab": "t", "title": "T", "bugs": [
        {"id": "sqli", "owasp": "A03", "severity": "critical",
         "match": {"owasp": "A03", "asset_contains": "/login", "keywords": ["sqli", "sql injection"]}},
        {"id": "xss", "owasp": "A03", "severity": "medium", "points": 5,
         "match": {"owasp": "A03", "keywords": ["xss"]}},
        {"id": "ssrf", "owasp": "A10", "severity": "high", "match": {"owasp": "A10"}},
    ]}
    findings = [
        {"title": "SQLi in login", "category": "A03", "affected_assets": ["http://x/login"], "verification_status": "verified"},
        {"title": "Reflected XSS", "category": "A03", "verification_status": "unverified"},  # excluded (verified filter)
    ]
    res = score(truth, findings, "verified")
    got = {r["id"]: r["found"] for r in res}
    assert got == {"sqli": True, "xss": False, "ssrf": False}, got
    s = summarize(truth, res, "verified")
    # points: sqli=10 found; xss=5 not; ssrf=7 not. total=22 got=10
    assert s["points"] == 10 and s["total_points"] == 22, s
    assert s["found_bugs"] == 1 and s["total_bugs"] == 3
    # status any -> xss verified now counts
    res2 = score(truth, findings, "any")
    got2 = {r["id"]: r["found"] for r in res2}
    assert got2["xss"] is True, got2
    print("selftest OK")


def main(argv=None):
    p = argparse.ArgumentParser(description="Pwnix benchmark scorer (bug-level ground-truth).")
    p.add_argument("--report", help="report document JSON (rtd export format=json)")
    p.add_argument("--truth", help="ground-truth file (benchmark/labs/<lab>.json or .yaml)")
    p.add_argument("--status", default="verified", choices=["verified", "any"])
    p.add_argument("--history", default=DEFAULT_HISTORY, help="append-only JSONL; '' to disable")
    p.add_argument("--json", action="store_true")
    p.add_argument("--show-history", action="store_true")
    p.add_argument("--selftest", action="store_true")
    args = p.parse_args(argv)

    if args.selftest:
        selftest(); return 0
    if args.show_history:
        show_history(args.history); return 0
    if not args.report or not args.truth:
        p.error("--report and --truth are required (or --show-history/--selftest)")
    run(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
