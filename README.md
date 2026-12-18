# CodeAudit

[![CI](https://github.com/fairooz-rubayet/codeaudit-sast-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/fairooz-rubayet/codeaudit-sast-lite/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**SAST-lite for everyday code** — a dependency-free, line-based scanner that
flags hardcoded secrets (with snippets redacted), dangerous calls
(`eval`/`exec`/`pickle`), SQL string formatting, disabled TLS verification,
weak hashes, unsafe YAML loading, wildcard CORS, and more. Text or JSON
reports with severity-gated exit codes for CI.

## Quick start

```bash
git clone https://github.com/fairooz-rubayet/codeaudit-sast-lite.git
cd codeaudit-sast-lite
pip install -e ".[test]"

codeaudit scan src/                              # human-readable findings
codeaudit scan . --json report.json --fail-on high   # CI gate: exit 1 on high+
codeaudit demo
```

```python
from codeaudit import scan_tree, meets_threshold

findings = scan_tree("src/")
if meets_threshold(findings, "high"):
    raise SystemExit("high-severity findings present")
```

Suppress a reviewed false positive on the line itself:

```python
eval(user_input)  # codeaudit: ignore
```

## How it works

```mermaid
flowchart LR
    ROOT[file tree] --> WALK[walk, skip VCS/binary/vendor dirs]
    WALK --> RULES[regex rule catalogue<br/>14 rules]
    RULES --> REDACT[redact secret snippets]
    REDACT --> REP[text / JSON findings]
    REP --> GATE{severity >= fail-on?}
    GATE -->|yes| EXIT1[exit 1]
    GATE -->|no| EXIT0[exit 0]
```

Rules (id · severity): `private-key` critical · `aws-access-key`,
`hardcoded-secret`, `eval`, `exec`, `pickle-load`, `sql-string-format`,
`tls-verify-false` high · `os-system`, `shell-true`, `weak-hash`,
`yaml-unsafe-load`, `cors-wildcard` medium · `insecure-random` low.
Placeholder-looking values (`your-...`, `example-...`, `${VAR}`) are not
flagged as hardcoded secrets.

## Demo output

```text
$ codeaudit demo
vuln.py:3 [HIGH] hardcoded-secret
vuln.py:7 [HIGH] pickle-load
vuln.py:8 [MEDIUM] weak-hash
vuln.py:9 [HIGH] tls-verify-false
vuln.py:10 [HIGH] eval
clean sample: 0 findings; secret snippets redacted: True
demo OK
```

## Package layout

```text
src/codeaudit/
├── scanner.py   # rule catalogue, scan_text/scan_file/scan_tree, redaction
└── cli.py       # codeaudit scan|demo
```

## Testing

```bash
pip install -e ".[test]"
pytest
```

**15 tests** cover: every rule family (positive cases), placeholder and
clean-code negatives, secret redaction in snippets (the literal secret
value never appears in findings), `# codeaudit: ignore` suppression,
binary/VCS skipping, severity thresholds, and CLI exit codes/JSON output.

## Limitations and future work

- Regex-based triage, **not** a substitute for Semgrep/CodeQL: no AST,
  dataflow, or cross-file analysis; expect both false positives (reviewed
  via suppression comments) and false negatives (obfuscated payloads).
- Rules target Python/JS-flavoured patterns first; C/C++ and shell files
  are scanned by the same text rules with lower precision.
- Secret detection is pattern-based (assignments, AWS key shape, PEM
  headers). Entropy-based secret scanning is a natural extension.
- Findings include a redacted first-160-chars snippet; ensure reports
  themselves are stored with the same care as the code they describe.

## License

[MIT](LICENSE)
