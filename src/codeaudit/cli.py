"""Command-line interface: ``codeaudit``.

Usage:
    codeaudit scan PATH [--json report.json] [--fail-on high]
    codeaudit demo
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from .scanner import meets_threshold, scan_file, scan_text, scan_tree

VULN_SAMPLE = '''import pickle, hashlib, requests

api_key = "sk-live-1234567890abcdef"
token = "your-api-token-here"  # placeholder, must not be flagged

def handler(data):
    obj = pickle.loads(data)
    digest = hashlib.md5(data).hexdigest()
    requests.get("https://example.invalid", verify=False)
    eval(data.decode())
    return digest
'''

CLEAN_SAMPLE = '''import hashlib
import secrets

def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def new_token() -> str:
    return secrets.token_hex(32)
'''


def _cmd_scan(args) -> int:
    path = Path(args.path)
    findings = scan_tree(path) if path.is_dir() else scan_file(path)
    if args.json:
        Path(args.json).write_text(json.dumps({"findings": findings}, indent=2),
                                   encoding="utf-8")
        print("json report: %s (%d findings)" % (args.json, len(findings)))
    for f in findings:
        print("%s:%d:%d [%s] %s %s" % (f["path"], f["line"], f["column"],
                                      f["severity"].upper(), f["rule_id"], f["message"]))
    if not findings:
        print("no findings")
    if args.fail_on and meets_threshold(findings, args.fail_on):
        print("FAIL: findings at or above severity '%s'" % args.fail_on, file=sys.stderr)
        return 1
    return 0


def _cmd_demo() -> int:
    print("codeaudit demo")
    print("-" * 64)
    findings = scan_text(VULN_SAMPLE, path="vuln.py")
    for f in findings:
        print("%s:%d [%s] %s" % (f["path"], f["line"], f["severity"].upper(), f["rule_id"]))
    ids = {f["rule_id"] for f in findings}
    assert {"hardcoded-secret", "pickle-load", "weak-hash",
            "tls-verify-false", "eval"} <= ids
    assert all("sk-live" not in f["snippet"] for f in findings), "secret leaked into snippet"
    clean = scan_text(CLEAN_SAMPLE, path="clean.py")
    assert clean == [], clean
    print("clean sample: 0 findings; secret snippets redacted: True")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "vuln.py").write_text(VULN_SAMPLE, encoding="utf-8")
        rc = main(["scan", str(root), "--fail-on", "high"])
        assert rc == 1
    print("demo OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="codeaudit", description="SAST-lite scanner for secrets and dangerous patterns")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="vulnerable-vs-clean sample walkthrough")
    p = sub.add_parser("scan", help="scan a file or directory tree")
    p.add_argument("path")
    p.add_argument("--json", default=None, help="write JSON report here")
    p.add_argument("--fail-on", default=None,
                   choices=["info", "low", "medium", "high", "critical"],
                   help="exit 1 if any finding is at or above this severity")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return _cmd_demo()
    return _cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
