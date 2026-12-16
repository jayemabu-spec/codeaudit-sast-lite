"""Line-based SAST-lite scanning for secrets and dangerous patterns.

This is deliberately a *triage* tool: regex rules with explicit,
reviewable patterns and redacted snippets.  It is not a replacement
for a full AST/dataflow analyser (Semgrep, CodeQL) — see Limitations.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Tuple

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             "dist", "build", ".tox", ".mypy_cache", ".pytest_cache"}
_PLACEHOLDERS = ("example", "placeholder", "your-", "your_", "xxxx", "${",
                 "<your", "redacted", "todo", "changeme-to")

# (rule_id, severity, regex, message)
_RULES: List[Tuple[str, str, str, str]] = [
    ("private-key", "critical", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
     "embedded private key material"),
    ("aws-access-key", "high", r"\bAKIA[0-9A-Z]{16}\b", "AWS access key id pattern"),
    ("hardcoded-secret", "high",
     r"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret|token|access[_-]?key|auth[_-]?token)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]",
     "hardcoded credential assignment"),
    ("eval", "high", r"\beval\s*\(", "eval() executes arbitrary code"),
    ("exec", "high", r"\bexec\s*\(", "exec() executes arbitrary code"),
    ("pickle-load", "high", r"\bpickle\.loads?\s*\(", "pickle deserialisation of untrusted data is code execution"),
    ("sql-string-format", "high", r"\.(?:execute|executemany|executescript)\s*\([^)]*(?:%|\.format\s*\(|\+)",
     "SQL built by string formatting (injection risk); use parameters"),
    ("tls-verify-false", "high", r"\bverify\s*=\s*False\b", "TLS certificate verification disabled"),
    ("os-system", "medium", r"\bos\.system\s*\(", "os.system shell invocation"),
    ("shell-true", "medium", r"\bshell\s*=\s*True\b", "shell=True in subprocess"),
    ("weak-hash", "medium", r"(?:hashlib\.(?:md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"])",
     "weak hash (md5/sha1) used; prefer sha256+ for integrity, bcrypt/argon2 for passwords"),
    ("yaml-unsafe-load", "medium", r"\byaml\.load\s*\((?![^)]*SafeLoader)",
     "yaml.load without SafeLoader"),
    ("insecure-random", "low", r"\brandom\.(?:random|randint|choice|randrange)\s*\(",
     "non-cryptographic random; use secrets/SystemRandom for security values"),
    ("cors-wildcard", "medium",
     r"(?:allow_origins\s*=\s*\[\s*['\"]\*|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*)",
     "wildcard CORS origin"),
]
_COMPILED = [(rid, sev, re.compile(pat), msg) for rid, sev, pat, msg in _RULES]
_SECRET_VALUE_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|api[_-]?key|secret|token|access[_-]?key|auth[_-]?token)\b\s*[:=]\s*['\"])[^'\"]{8,}['\"]")
_AWS_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")


def _redact(line: str) -> str:
    line = _SECRET_VALUE_RE.sub(r"\1********", line)
    line = _AWS_RE.sub("AKIA****************", line)
    return line.strip()[:160]


def scan_text(text: str, path: str = "<memory>") -> List[Dict]:
    findings: List[Dict] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "codeaudit: ignore" in line or "# nosec" in line:
            continue
        for rule_id, severity, pattern, message in _COMPILED:
            for m in pattern.finditer(line):
                if rule_id == "hardcoded-secret":
                    value = m.group(1)
                    lowered = value.lower()
                    if any(p in lowered for p in _PLACEHOLDERS):
                        continue
                findings.append({
                    "rule_id": rule_id, "severity": severity, "path": path,
                    "line": lineno, "column": m.start() + 1,
                    "message": message, "snippet": _redact(line),
                })
    findings.sort(key=lambda f: (f["line"], f["column"], f["rule_id"]))
    return findings


def scan_file(path) -> List[Dict]:
    raw = Path(path).read_bytes()
    if b"\x00" in raw[:4096]:
        return []  # binary file: out of scope for a text scanner
    text = raw.decode("utf-8", errors="replace")
    return scan_text(text, path=str(path))


def scan_tree(root) -> List[Dict]:
    root = Path(root)
    findings: List[Dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            findings.extend(scan_file(Path(dirpath) / name))
    findings.sort(key=lambda f: (f["path"], f["line"], f["column"], f["rule_id"]))
    return findings


def meets_threshold(findings: List[Dict], min_severity: str) -> bool:
    threshold = SEVERITY_RANK[min_severity]
    return any(SEVERITY_RANK[f["severity"]] >= threshold for f in findings)
