#!/usr/bin/env python3
"""Validate and index the pinned PayloadsAllTheThings subset for pwnix-data:local.

This script is copied into the build context by datapack.go and run inside the
Docker build. It verifies every allowlisted source file against its pinned
SHA-256, copies it into the image tree, extracts bounded headings/snippets,
writes payloads-index.json and payloads.sha256, and writes
/opt/pwnix-data/manifest.json after the wordlists have been staged.

Standard library only. Deterministic output (sorted keys, compact JSON,
fixed entry order).
"""

import argparse
import hashlib
import json
import os
import re
import sys

PAYLOADS_COMMIT = "40ec65b3d4b2d48f7879791ef5066b4e481f42cb"
SECLISTS_COMMIT = "5f007371eecc99c4a2c335b806f78cf5fc03cf57"
LICENSE = "MIT"

MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 25 * 1024 * 1024
MAX_SNIPPETS = 12
MAX_SNIPPET_CHARS = 320
MAX_HEADINGS = 16
MAX_HEADING_CHARS = 120

# (category, source path relative to PayloadsAllTheThings root, destination path
# relative to /opt/pwnix-data/files/payloads, expected sha256 of the source file).
ALLOWLIST = [
    ("xss", "XSS Injection/README.md", "xss/README.md", "c91931c0c75171cbad660b9eaf0483fe56013e9e98e9d229e25e9c25e9a49cdb"),
    ("xss", "XSS Injection/1 - XSS Filter Bypass.md", "xss/01-filter-bypass.md", "f8e40d7dbdff25eae40ab8fb8c2e9833c9c6a86d1e81c48536ac03b2254c7fb2"),
    ("xss", "XSS Injection/2 - XSS Polyglot.md", "xss/02-polyglot.md", "e41979c882cc807edb05464575894e87c410ab7444facd45d35accc2bda9dcb1"),
    ("xss", "XSS Injection/3 - XSS Common WAF Bypass.md", "xss/03-waf-bypass.md", "3ae9c2aed72e2dc37fb3fe12eea34de6c2be7cbe4966552da9693010d79fb6fa"),
    ("xss", "XSS Injection/4 - CSP Bypass.md", "xss/04-csp-bypass.md", "8c8b411bf02615f4b63f59800a2c7082bd54ce2cb60400b988bf24b1f143b558"),
    ("xss", "XSS Injection/5 - XSS in Angular.md", "xss/05-angular.md", "7ca2092189240095a7b1235ee3d82fa515a2efe82d8185df81d4b524d9c23b32"),
    ("xss", "XSS Injection/Intruders/XSS_Polyglots.txt", "xss/xss-polyglots.txt", "9f6c3b5e327827b24bd30f7786fd4e0834a13ea5d3ebceee401e0d63f4e754eb"),
    ("xss", "XSS Injection/Intruders/BRUTELOGIC-XSS-STRINGS.txt", "xss/brutelogic-xss-strings.txt", "9c3bff1e98c8809a96512fd1898628ab9bbe9bc59f20d10f0300299e20a5fedf"),
    ("xss", "XSS Injection/Intruders/BRUTELOGIC-XSS-JS.txt", "xss/brutelogic-xss-js.txt", "aee4b0513aed4339802619596534929fb06056aebde329308b7bf67973c45791"),
    ("xss", "XSS Injection/Intruders/JHADDIX_XSS.txt", "xss/jhaddix-xss.txt", "8465814a841462c2996e43c04df12419b428a9fa1205dc809feac6d5748bbad6"),
    ("xss", "XSS Injection/Intruders/xss_payloads_quick.txt", "xss/xss-payloads-quick.txt", "596353b83f5d3159f20292a205e7b24fab439d859bc5770ef3cfa6a394b712b1"),
    ("sqli", "SQL Injection/README.md", "sqli/README.md", "a0cd3c42c423f9199c74b65c814f72d7f4ad67c1c8b343110008a17bc9521af8"),
    ("sqli", "SQL Injection/MySQL Injection.md", "sqli/mysql.md", "8fd90e87a6ccce3dde2b673492c0b975296a16d90f1c8f5833a63e4b2f0fc6d9"),
    ("sqli", "SQL Injection/PostgreSQL Injection.md", "sqli/postgresql.md", "df10acafdc75ef880f8090df8a65424b692785f8fbf497e5656dc900e7ba3265"),
    ("sqli", "SQL Injection/MSSQL Injection.md", "sqli/mssql.md", "8aa71b7ce2f251cd54853739f81aeefe7b9e0deae493bdaeca10fd1e7fbadbf1"),
    ("sqli", "SQL Injection/OracleSQL Injection.md", "sqli/oracle.md", "d11a3b01c41ca38acba3ec20c5b3985cfd4a81269c285ce9ce1c05ba2e851871"),
    ("sqli", "SQL Injection/SQLite Injection.md", "sqli/sqlite.md", "f6bad93117b22ac5575260d55967cb030f2780d8dcb70f5a9a5e16e82f1dbf36"),
    ("sqli", "SQL Injection/BigQuery Injection.md", "sqli/bigquery.md", "fc9cef25a620ae18f26192c9d8edf2701617b157d942a47bce1d1fdea1df328f"),
    ("sqli", "SQL Injection/Intruder/Generic_UnionSelect.txt", "sqli/generic-union-select.txt", "97c0c29b5a7dd86522968f697aa945c99279a46bcfdc23abc91380b5843ddf10"),
    ("sqli", "SQL Injection/Intruder/SQLi_Polyglots.txt", "sqli/sqli-polyglots.txt", "06891d333220a7094ff6623a3d03224738c672fc3977b6d4a9f8de91c77c4bdf"),
    ("sqli", "SQL Injection/Intruder/Generic_ErrorBased.txt", "sqli/generic-error-based.txt", "0db851ce365ffa9042b0609f692abc5e06e39c1af175503f12a9ae58e2459b32"),
    ("sqli", "SQL Injection/Intruder/Generic_TimeBased.txt", "sqli/generic-time-based.txt", "5151d74486f125e2cea74c5a4883036680892f36df2bd9aaa40fa42ecacda810"),
    ("sqli", "SQL Injection/Intruder/Auth_Bypass.txt", "sqli/auth-bypass.txt", "37c699933b6985816b53235d21efbcd89a6c3fa7538abab913bc6796ca481d9e"),
    ("ssrf", "Server Side Request Forgery/README.md", "ssrf/README.md", "265259bb7c56d035225381d6df4bbfc84f29cd77a056634affaecd3cbc2e1e31"),
    ("ssrf", "Server Side Request Forgery/SSRF-Advanced-Exploitation.md", "ssrf/advanced-exploitation.md", "59e7475347527cdb94edbb810856d56ef9e677c542f5b01246db328474f029e7"),
    ("ssrf", "Server Side Request Forgery/SSRF-Cloud-Instances.md", "ssrf/cloud-instances.md", "f6b20e634d4ae9864a356146b2b5d66a5f17ac690c359fc4fdeb506976db8c17"),
    ("command-injection", "Command Injection/README.md", "command-injection/README.md", "90ce8a7d48c390dc897de5e62576de27c9ec049dd588ae85438a932bb556c87c"),
    ("command-injection", "Command Injection/Intruder/command_exec.txt", "command-injection/command-exec.txt", "e67a624f363af20b3c35b0016445454a7a36cfe85f9e4ce996b91755e602cf33"),
    ("command-injection", "Command Injection/Intruder/command-execution-unix.txt", "command-injection/command-execution-unix.txt", "93d437305481bcf88f2adb742cba0de8c447a0e62377b9acb481e82c887aa5d4"),
    ("file-inclusion", "File Inclusion/README.md", "file-inclusion/README.md", "ef8cf45b3453ecd8baea2413ccb0e400e33fe7ae86cd7bd731af342db2a892b5"),
    ("file-inclusion", "File Inclusion/Wrappers.md", "file-inclusion/wrappers.md", "35ca7f5a54ffaf5c90458c2f2a799afd8667c52e62a7cd2623ad9c3ae2098d34"),
    ("file-inclusion", "File Inclusion/LFI-to-RCE.md", "file-inclusion/lfi-to-rce.md", "92c90735331c2a90700f3bdf49b6317e86174f0278b0c8dce85166908818ecd1"),
    ("file-inclusion", "File Inclusion/Intruders/JHADDIX_LFI.txt", "file-inclusion/jhaddix-lfi.txt", "72f8385f3660da85e65d9bae538f435830a9710b5edd1947b0388d3524085a6f"),
    ("file-inclusion", "File Inclusion/Intruders/List_Of_File_To_Include.txt", "file-inclusion/list-of-files-to-include.txt", "93c7d6ce76d19a4bcdc7b0e797e86aef1b4f648c9f5caa8e4a6007b8210a14a4"),
    ("file-inclusion", "File Inclusion/Intruders/Linux-files.txt", "file-inclusion/linux-files.txt", "a6140e72d3c41ff8a98e7f6e48f03cbd77128041b0f798523c1ec42630e0fa5c"),
    ("file-inclusion", "File Inclusion/Intruders/Windows-files.txt", "file-inclusion/windows-files.txt", "30c8a9f2685c2e4845456651d08c7e5227ce4b3632d692ca4fd90fb691242f5c"),
    ("file-inclusion", "File Inclusion/Intruders/php-filter-iconv.txt", "file-inclusion/php-filter-iconv.txt", "74a006043e51af20b656e3df58a67f04e445b5c84abd6861b4b3cc394093fff0"),
    ("directory-traversal", "Directory Traversal/README.md", "directory-traversal/README.md", "e32fcb1d1744bf133cc112062015dc5686a280ebc48d1cc3befeba0c5eef24bb"),
    ("directory-traversal", "Directory Traversal/Intruder/directory_traversal.txt", "directory-traversal/directory-traversal.txt", "9e97863bdb5ded069a1df215888aaa4feb2d000e067d2eefaafd1b37586fb204"),
    ("directory-traversal", "Directory Traversal/Intruder/deep_traversal.txt", "directory-traversal/deep-traversal.txt", "b730e8b2e7fbf7bec7da7b34a2d3dd7e46fc4c199370f3e4fd766ff1419ce3d8"),
    ("directory-traversal", "Directory Traversal/Intruder/traversals-8-deep-exotic-encoding.txt", "directory-traversal/traversals-exotic-encoding.txt", "264bba03f964e6570087e6b3cfeea910bf751b968124c9018c6b1cb3661b5569"),
    ("ssti", "Server Side Template Injection/README.md", "ssti/README.md", "04f98964df72bd8701e348fd5533985c3e588fa299972c3b7e1008df3d6f3cf0"),
    ("ssti", "Server Side Template Injection/ASP.md", "ssti/asp.md", "0d97a2de9133f2837f9dd47ce48eba652b2e71b5a2d32760dce41b81727f3dcf"),
    ("ssti", "Server Side Template Injection/Elixir.md", "ssti/elixir.md", "a29d7eefc8c665627c9323fe9f10111eab443e7ab4a87eff145302c7530f13e5"),
    ("ssti", "Server Side Template Injection/Java.md", "ssti/java.md", "19ee3b4f55b6becd396c3c1d24e4bc9206faaa355673880307bdd1cd049d157a"),
    ("ssti", "Server Side Template Injection/JavaScript.md", "ssti/javascript.md", "0bfcd42e2dd6be8e112ccc7ceeac4a2db8f373c3faaa7b5c1a0504516377d592"),
    ("ssti", "Server Side Template Injection/PHP.md", "ssti/php.md", "189cf30c7e41cdc74e910d8e27de21526b656c17e2966aaab677616289dcaf43"),
    ("ssti", "Server Side Template Injection/Python.md", "ssti/python.md", "c4b2c65a28f1e723a5271d30760f7b936f302648683061a7e9b8489d1a1f1b30"),
    ("ssti", "Server Side Template Injection/Ruby.md", "ssti/ruby.md", "1d541d983ca86c72f28efddc368502c53f087a4a787306c2c7bc48b7f3fe1d32"),
    ("ssti", "Server Side Template Injection/Intruder/ssti.fuzz", "ssti/ssti.fuzz", "c79d8cf64202da8333e50d7ae14ade1100e13f25676323846372b189fbb7d138"),
    ("graphql-api", "GraphQL Injection/README.md", "graphql-api/README.md", "0c1fd369383ad9fbcbcac588b1fffc5e6763a2fb24ad18fc5382e7b2f02e7fbc"),
]

WORDLIST_DATASETS = [
    ("dir-small", "seclists/dir-small.txt", "SecLists", "MIT"),
    ("dir-medium", "seclists/dir-medium.txt", "SecLists", "MIT"),
    ("dns-small", "seclists/dns-small.txt", "SecLists", "MIT"),
    ("users-small", "seclists/users-small.txt", "SecLists", "MIT"),
    ("passwords-small", "seclists/passwords-small.txt", "SecLists", "MIT"),
]


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sanitize_text(text, max_chars):
    out = []
    for ch in text:
        if ch in "\n\r\t":
            out.append(" ")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(" ")
        else:
            out.append(ch)
    collapsed = re.sub(r"\s+", " ", "".join(out)).strip()
    if len(collapsed) > max_chars:
        collapsed = collapsed[: max_chars - 1].rstrip() + "…"
    return collapsed


def humanize(path):
    stem = os.path.splitext(os.path.basename(path))[0]
    words = re.sub(r"[-_]+", " ", stem).strip()
    return words[:1].upper() + words[1:] if words else stem


def extract_index_fields(data, dest):
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    is_markdown = dest.lower().endswith(".md")
    lines = text.split("\n")
    headings = []
    seen_headings = set()
    title = ""
    code_candidates = []
    prose_candidates = []
    in_fence = False
    for raw_line in lines:
        line = raw_line.strip()
        if is_markdown and line.startswith("\x60\x60\x60"):
            in_fence = not in_fence
            continue
        if in_fence or (not is_markdown and line):
            cleaned = sanitize_text(line, MAX_SNIPPET_CHARS)
            if len(cleaned) >= 3:
                code_candidates.append(cleaned)
            continue
        if not is_markdown or not line:
            continue
        match = re.match(r"^(#{1,4})\s+(.+)$", line)
        if match:
            heading = sanitize_text(match.group(2).lstrip("#").strip(), MAX_HEADING_CHARS)
            if heading:
                if len(match.group(1)) == 1 and not title:
                    title = heading
                if heading not in seen_headings and len(headings) < MAX_HEADINGS:
                    seen_headings.add(heading)
                    headings.append(heading)
            continue
        if (line.startswith("![") or line.startswith("- [") or line.startswith("* [")
                or line.startswith("|") or line.startswith("<img") or line.startswith("<p align")
                or line.startswith("<div") or line.startswith("---") or line.startswith("===")):
            continue
        cleaned = sanitize_text(line.lstrip(">").lstrip("-*+ ").strip(), MAX_SNIPPET_CHARS)
        if len(cleaned) >= 8:
            prose_candidates.append(cleaned)
    if not title:
        title = humanize(dest)
    snippets = []
    seen_snippets = set()
    for candidate in code_candidates + prose_candidates:
        if candidate in seen_snippets:
            continue
        seen_snippets.add(candidate)
        snippets.append(candidate)
        if len(snippets) >= MAX_SNIPPETS:
            break
    return title, headings, snippets


def write_file(path, data):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o444)


def write_manifest(root, files_index):
    files_root = os.path.join(root, "files")
    entries = []
    payload_entries = []
    total_bytes = 0
    for entry in files_index:
        if entry["id"] == "payloads-index":
            continue
        rel = entry["path"]
        full = os.path.join(files_root, rel)
        with open(full, "rb") as handle:
            data = handle.read()
        digest = sha256_hex(data)
        if len(data) > 8 * 1024 * 1024:
            raise SystemExit("dataset %s exceeds per-file bound" % entry["id"])
        entries.append({
            "id": entry["id"],
            "path": rel,
            "sha256": digest,
            "bytes": len(data),
            "source": entry["source"],
            "source_commit": entry["source_commit"],
            "license": entry["license"],
        })
        total_bytes += len(data)
    payload_root = os.path.join(files_root, "payloads")
    for category, _src, dest, expected_sha in ALLOWLIST:
        rel = "payloads/" + dest
        full = os.path.join(payload_root, dest)
        with open(full, "rb") as handle:
            data = handle.read()
        digest = sha256_hex(data)
        if digest != expected_sha:
            raise SystemExit("staged payload hash mismatch for %s" % rel)
        payload_entries.append({
            "path": rel,
            "category": category,
            "sha256": digest,
            "bytes": len(data),
        })
        total_bytes += len(data)
    index_path = os.path.join(payload_root, "payloads-index.json")
    with open(index_path, "rb") as handle:
        index_data = handle.read()
    index_entry = {
        "id": "payloads-index",
        "path": "payloads/payloads-index.json",
        "sha256": sha256_hex(index_data),
        "bytes": len(index_data),
        "source": "PayloadsAllTheThings",
        "source_commit": PAYLOADS_COMMIT,
        "license": LICENSE,
    }
    entries.append(index_entry)
    total_bytes += len(index_data)
    if total_bytes > MAX_TOTAL_BYTES:
        raise SystemExit("total data bytes %d exceed %d" % (total_bytes, MAX_TOTAL_BYTES))
    manifest = {
        "version": 1,
        "datasets": entries,
        "files": payload_entries,
        "total_bytes": total_bytes,
        "sources": {
            "SecLists": {"source_commit": SECLISTS_COMMIT, "license": "MIT"},
            "PayloadsAllTheThings": {"source_commit": PAYLOADS_COMMIT, "license": LICENSE},
        },
    }
    encoded = (json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    manifest_path = os.path.join(root, "manifest.json")
    os.makedirs(root, mode=0o755, exist_ok=True)
    with open(manifest_path, "wb") as handle:
        handle.write(encoded)
    os.chmod(manifest_path, 0o444)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--src", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--expected-index-sha", required=True)
    parser.add_argument("--root", required=True, help="pwnix-data root containing files/ for manifest.json")
    args = parser.parse_args()

    if args.commit != PAYLOADS_COMMIT:
        raise SystemExit("unexpected PayloadsAllTheThings commit: %s" % args.commit)
    if not os.path.isdir(args.src):
        raise SystemExit("payloads source tree missing: %s" % args.src)

    entries = []
    checksum_lines = []
    payload_bytes = 0
    for category, src_rel, dest_rel, expected_sha in ALLOWLIST:
        src_path = os.path.join(args.src, src_rel)
        if not os.path.isfile(src_path):
            raise SystemExit("missing allowlisted payload source file: %s" % src_rel)
        with open(src_path, "rb") as handle:
            data = handle.read()
        digest = sha256_hex(data)
        if digest != expected_sha:
            raise SystemExit("sha256 mismatch for %s: got %s expected %s" % (src_rel, digest, expected_sha))
        payload_bytes += len(data)
        if payload_bytes > MAX_PAYLOAD_BYTES:
            raise SystemExit("payload subset exceeds %d bytes" % MAX_PAYLOAD_BYTES)
        dest_path = os.path.join(args.out, dest_rel)
        write_file(dest_path, data)
        checksum_lines.append("%s  payloads/%s\n" % (digest, dest_rel))
        title, headings, snippets = extract_index_fields(data, dest_rel)
        entries.append({
            "category": category,
            "title": title,
            "path": "payloads/" + dest_rel,
            "source_path": src_rel,
            "sha256": digest,
            "bytes": len(data),
            "headings": headings,
            "snippets": snippets,
            "source_commit": PAYLOADS_COMMIT,
            "license": LICENSE,
        })

    index_doc = {
        "version": 1,
        "source": "PayloadsAllTheThings",
        "source_commit": PAYLOADS_COMMIT,
        "license": LICENSE,
        "entries": entries,
    }
    index_bytes = (json.dumps(index_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    if len(index_bytes) > MAX_INDEX_BYTES:
        raise SystemExit("payloads-index.json exceeds %d bytes" % MAX_INDEX_BYTES)
    index_sha = sha256_hex(index_bytes)
    if index_sha != args.expected_index_sha:
        raise SystemExit("payloads-index.json sha256 mismatch: got %s expected %s" % (index_sha, args.expected_index_sha))
    write_file(os.path.join(args.out, "payloads-index.json"), index_bytes)
    checksum_lines.append("%s  payloads/payloads-index.json\n" % index_sha)
    checksum_path = os.path.join(args.out, "..", "..", "payloads.sha256")
    # checksum file lives outside the files tree at /opt/pwnix-data/payloads.sha256
    checksum_path = os.path.normpath(checksum_path)
    os.makedirs(os.path.dirname(checksum_path), mode=0o755, exist_ok=True)
    with open(checksum_path, "w", encoding="utf-8") as handle:
        handle.writelines(sorted(checksum_lines))
    os.chmod(checksum_path, 0o444)

    manifest_index = [
        {"id": ds_id, "path": rel, "source": source, "source_commit": SECLISTS_COMMIT, "license": lic}
        for ds_id, rel, source, lic in WORDLIST_DATASETS
    ]
    manifest_index.append({
        "id": "payloads-index",
        "path": "payloads/payloads-index.json",
        "source": "PayloadsAllTheThings",
        "source_commit": PAYLOADS_COMMIT,
        "license": LICENSE,
    })
    write_manifest(args.root, manifest_index)
    print("payloads-index sha256:", index_sha)
    print("payload files:", len(ALLOWLIST), "payload bytes:", payload_bytes, "index bytes:", len(index_bytes))


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # fail closed with a clear message
        print("data index error: %s" % exc, file=sys.stderr)
        sys.exit(1)
