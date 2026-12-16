"""Tests for scanner rules, redaction, suppression, and CLI codes."""
import json

from codeaudit import meets_threshold, scan_file, scan_text, scan_tree
from codeaudit.cli import main


def ids(findings):
    return {f["rule_id"] for f in findings}


class TestRules:
    def test_hardcoded_secret_and_redaction(self):
        findings = scan_text('api_key = "sk-live-1234567890abcdef"\n', "a.py")
        assert ids(findings) == {"hardcoded-secret"}
        assert "sk-live" not in findings[0]["snippet"]
        assert "********" in findings[0]["snippet"]

    def test_placeholder_not_flagged(self):
        assert scan_text('token = "your-api-token-here"\n', "a.py") == []
        assert scan_text('password = "example-password"\n', "a.py") == []

    def test_aws_key(self):
        findings = scan_text('key = "AKIAIOSFODNN7EXAMPLE"\n', "a.py")
        assert "aws-access-key" in ids(findings)
        assert "AKIAIOSFODNN7EXAMPLE" not in findings[0]["snippet"]

    def test_private_key_header(self):
        findings = scan_text("-----BEGIN RSA PRIVATE KEY-----\n", "k.pem")
        assert findings[0]["severity"] == "critical"

    def test_dangerous_calls(self):
        text = ("eval(x)\nexec(y)\npickle.loads(z)\nos.system(cmd)\n"
                "subprocess.run(c, shell=True)\n")
        found = ids(scan_text(text, "a.py"))
        assert {"eval", "exec", "pickle-load", "os-system", "shell-true"} <= found

    def test_weak_hash_and_random(self):
        text = "hashlib.md5(x)\nrandom.random()\n"
        found = ids(scan_text(text, "a.py"))
        assert found == {"weak-hash", "insecure-random"}

    def test_sql_format_and_tls(self):
        text = ('cur.execute("SELECT * FROM t WHERE id=%s" % i)\n'
                'requests.get(u, verify=False)\n')
        found = ids(scan_text(text, "a.py"))
        assert "sql-string-format" in found
        assert "tls-verify-false" in found

    def test_yaml_unsafe(self):
        findings = scan_text("yaml.load(data)\n", "a.py")
        assert ids(findings) == {"yaml-unsafe-load"}
        assert scan_text("yaml.load(data, Loader=yaml.SafeLoader)\n", "a.py") == []

    def test_suppression_comment(self):
        text = 'eval(x)  # codeaudit: ignore\n'
        assert scan_text(text, "a.py") == []

    def test_clean_code_no_findings(self):
        text = ("import hashlib\nimport secrets\n"
                "def f(d):\n    return hashlib.sha256(d).hexdigest(), secrets.token_hex(8)\n")
        assert scan_text(text, "ok.py") == []


class TestTreeScan:
    def test_scan_tree_skips_binary_and_vcs(self, tmp_path):
        (tmp_path / "app.py").write_text("eval(x)\n", encoding="utf-8")
        (tmp_path / "blob.bin").write_bytes(b"\x00\x01eval(x)")
        (tmp_path / ".git").mkdir()
        (tmp_path / ".git" / "hidden.py").write_text("eval(x)\n", encoding="utf-8")
        findings = scan_tree(tmp_path)
        assert [f["path"].endswith("app.py") for f in findings] == [True]

    def test_meets_threshold(self):
        findings = scan_text("eval(x)\n", "a.py")
        assert meets_threshold(findings, "high") is True
        assert meets_threshold(findings, "critical") is False
        assert meets_threshold([], "low") is False


class TestCli:
    def test_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "demo OK" in out
        assert "sk-live" not in out

    def test_scan_exit_codes_and_json(self, tmp_path, capsys):
        vuln = tmp_path / "v.py"
        vuln.write_text("eval(x)\n", encoding="utf-8")
        report = tmp_path / "r.json"
        assert main(["scan", str(vuln), "--json", str(report)]) == 0
        data = json.loads(report.read_text(encoding="utf-8"))
        assert data["findings"][0]["rule_id"] == "eval"
        capsys.readouterr()
        assert main(["scan", str(vuln), "--fail-on", "high"]) == 1

    def test_scan_clean_file(self, tmp_path, capsys):
        ok = tmp_path / "ok.py"
        ok.write_text("import hashlib\n", encoding="utf-8")
        assert main(["scan", str(ok), "--fail-on", "low"]) == 0
        assert "no findings" in capsys.readouterr().out
