"""门神代码安全审计单元测试。

运行：python -m unittest discover -s tests -p "test_*.py" -v
测试 fixture 在临时目录生成，探针（凭据）运行时拼装，源码不含可识别字面量。
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from menshen import CodeAuditPolicy, CodeAuditor
from menshen.audit import AuditInputError, AuditVerdict, render_report
from menshen.codeaudit import RULE_MAP
from menshen.ledger import Ledger
from menshen.models import Severity

SECRET = "Zx9" + "Qw8" + "Er7" + "Ty6"
CLOUD_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


class CodeAuditBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write_files(self, files: dict[str, str]) -> Path:
        for rel, content in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return self.root

    def audit(self, policy: CodeAuditPolicy | None = None, **kwargs):
        report = CodeAuditor(policy).audit(self.root, audit_id="CODE-UT", **kwargs)
        return report

    @staticmethod
    def hits(report, rule_id: str):
        return [f for f in report.findings if f.rule_id == rule_id]


class CleanProjectTests(CodeAuditBase):
    def test_clean_project_passes_all_rules(self) -> None:
        self.write_files({
            "app.py": "\n".join([
                "import hashlib",
                "import secrets",
                "import yaml",
                "import requests",
                "",
                "def load(data):",
                "    return yaml.safe_load(data)",
                "",
                "def query(cursor, user_id):",
                "    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
                "",
                "def digest(value):",
                "    return hashlib.sha256(value).hexdigest()",
                "",
                "def fetch(url):",
                "    return requests.get(url, timeout=5, verify=True)",
                "",
                "def new_token():",
                "    return secrets.token_hex(16)",
            ]),
            "web.js": "function setText(el, text) {\n    el.textContent = text;\n}\n",
            ".env": "DEBUG=false\nAPP_SECRET=${APP_SECRET}\n",
            "requirements.txt": "requests==2.31.0\nflask==3.0.0\n",
        })
        report = self.audit()
        self.assertEqual(report.findings, [])
        self.assertIs(report.verdict, AuditVerdict.PASS)
        self.assertEqual(len(report.rules_checked), 14)
        self.assertEqual(report.skipped_rules, {})
        self.assertEqual(report.scanned["python_files"], 1)
        self.assertEqual(report.scanned["js_ts_files"], 1)
        self.assertEqual(report.scanned["requirements_files"], 1)


class SecretsTests(CodeAuditBase):
    def test_hardcoded_secrets_detected_and_hidden(self) -> None:
        self.write_files({
            "app.py": "\n".join([
                "API_TOKEN = '" + SECRET + "'",
                "DB_URL = 'postgres://app:" + SECRET + "@db/app'",
                "AWS_ACCESS_KEY_ID = '" + CLOUD_KEY + "'",
                "KEY = '-----BEGIN " + "RSA " + "PRIVATE KEY-----'",
                "SAFE_TOKEN = 'your_example_placeholder'",
            ]),
            ".env": "APP_SECRET=" + SECRET + "\nDB_PASSWORD=" + SECRET + "\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-01")
        self.assertGreaterEqual(len(hits), 6)
        messages = " ".join(f.message for f in hits)
        self.assertIn("值已隐藏", messages)
        self.assertIn("APP_SECRET", messages)
        self.assertIn("云访问密钥", messages)
        self.assertIn("私钥 PEM 头", messages)
        blob = str(report.to_dict()) + render_report(report)
        for probe in (SECRET, CLOUD_KEY, "PRIVATE KEY-----"):
            self.assertNotIn(probe, blob)
        self.assertFalse(any("SAFE_TOKEN" in f.message for f in hits))

    def test_placeholders_and_non_secret_files_not_flagged(self) -> None:
        self.write_files({
            "config.yaml": "token: ${TOKEN}\npassword: changeme_please\napi_key: <your-api-key>\n",
            "notes.md": "示例：API_TOKEN = 'not-a-real-secret-value'\n",
        })
        report = self.audit()
        self.assertEqual(self.hits(report, "CODE-01"), [])


class PythonRuleTests(CodeAuditBase):
    def test_code02_command_injection(self) -> None:
        self.write_files({
            "cmd.py": "\n".join([
                "import os",
                "import subprocess",
                "from subprocess import run",
                "def a(cmd):",
                "    return subprocess.run(cmd, shell=True)",
                "def b(cmd):",
                "    os.system(cmd)",
                "def c(expr):",
                "    return eval(expr)",
                "def d(cmd):",
                "    return run(cmd, shell=True)",
                "def safe(cmd):",
                "    return subprocess.run(cmd, shell=False)",
            ]),
            "tool.js": "const cp = require('child_process');\ncp.exec(input);\n",
            "Main.java": "class Main { void f(String c) throws Exception { Runtime.getRuntime().exec(c); } }\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-02")
        targets = {f.target for f in hits}
        self.assertIn("cmd.py:5", targets)
        self.assertIn("cmd.py:7", targets)
        self.assertIn("cmd.py:9", targets)
        self.assertIn("cmd.py:11", targets)
        self.assertIn("tool.js:2", targets)
        self.assertIn("Main.java:1", targets)
        self.assertNotIn("cmd.py:13", targets)
        self.assertTrue(all(f.severity == Severity.HIGH for f in hits))
        self.assertTrue(any(f.cwe == "CWE-95" for f in hits))

    def test_code03_sql_injection_and_parameterized_safe(self) -> None:
        self.write_files({
            "db.py": "\n".join([
                "def a(cur, uid):",
                "    cur.execute(f'SELECT * FROM users WHERE id={uid}')",
                "def b(cur, name):",
                "    cur.execute('SELECT * FROM users WHERE name=' + name)",
                "def c(cur, uid):",
                "    cur.execute('SELECT * FROM users WHERE id=%s' % uid)",
                "def d(cur, uid):",
                "    cur.execute('SELECT * FROM users WHERE id={}'.format(uid))",
                "def safe(cur, uid):",
                "    cur.execute('SELECT * FROM users WHERE id=?', (uid,))",
                "def safe_literal(cur):",
                "    cur.execute('SELECT 1')",
            ]),
            "web.js": "db.query(`SELECT * FROM users WHERE id = ${userId}`);\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-03")
        self.assertEqual({f.target for f in hits}, {"db.py:2", "db.py:4", "db.py:6", "db.py:8", "web.js:1"})
        self.assertTrue(all(f.severity == Severity.HIGH for f in hits))

    def test_code04_deserialization_and_safe_loader(self) -> None:
        self.write_files({
            "ser.py": "\n".join([
                "import pickle",
                "import yaml",
                "def a(data):",
                "    return pickle.loads(data)",
                "def b(data):",
                "    return yaml.load(data)",
                "def c(data):",
                "    return yaml.load(data, Loader=yaml.SafeLoader)",
                "def d(data):",
                "    return yaml.safe_load(data)",
                "def e(data):",
                "    return yaml.load(data, Loader=yaml.Loader)",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-04")
        self.assertEqual({f.target for f in hits}, {"ser.py:4", "ser.py:6", "ser.py:12"})
        self.assertTrue(all(f.severity == Severity.HIGH for f in hits))

    def test_code05_weak_crypto(self) -> None:
        self.write_files({
            "crypto.py": "\n".join([
                "import hashlib",
                "from Crypto.Cipher import DES",
                "from cryptography.hazmat.primitives.ciphers import algorithms",
                "def a(x):",
                "    return hashlib.md5(x).hexdigest()",
                "def b(x):",
                "    return hashlib.sha1(x).hexdigest()",
                "def c(x):",
                "    return hashlib.new('md5', x)",
                "def d(k):",
                "    return DES.new(k)",
                "def e(k):",
                "    return algorithms.TripleDES(k)",
                "def safe(x):",
                "    return hashlib.sha256(x).hexdigest()",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-05")
        targets = {f.target for f in hits}
        self.assertIn("crypto.py:5", targets)
        self.assertIn("crypto.py:7", targets)
        self.assertIn("crypto.py:9", targets)
        self.assertIn("crypto.py:11", targets)
        self.assertIn("crypto.py:13", targets)
        self.assertNotIn("crypto.py:15", targets)
        self.assertTrue(all(f.severity == Severity.MEDIUM for f in hits))

    def test_code06_tls_verification_disabled(self) -> None:
        self.write_files({
            "tls.py": "\n".join([
                "import ssl",
                "import requests",
                "def a(url):",
                "    return requests.get(url, verify=False)",
                "def b():",
                "    return ssl._create_unverified_context()",
                "def c():",
                "    return ssl.CERT_NONE",
                "def safe(url):",
                "    return requests.get(url, verify=True)",
            ]),
            "web.js": "fetch(url, { rejectUnauthorized: false });\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            "run.sh": "curl -k https://example.com/api\ncurl --insecure https://example.com/api\ncurl https://example.com/api\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-06")
        targets = {f.target for f in hits}
        for expected in ("tls.py:4", "tls.py:6", "tls.py:8", "web.js:1", "web.js:2", "run.sh:1", "run.sh:2"):
            self.assertIn(expected, targets)
        self.assertNotIn("tls.py:10", targets)
        self.assertNotIn("run.sh:3", targets)
        high_lines = {f.target for f in hits if f.severity == Severity.HIGH}
        self.assertIn("tls.py:4", high_lines)

    def test_code07_archive_and_tempfile(self) -> None:
        self.write_files({
            "files.py": "\n".join([
                "import tarfile",
                "import tempfile",
                "def a(path, dst):",
                "    tarfile.open(path).extractall(dst)",
                "def b(path, dst):",
                "    with tarfile.open(path) as tar:",
                "        tar.extractall(dst, filter='data')",
                "def c():",
                "    return tempfile.mktemp()",
                "def d():",
                "    return tempfile.NamedTemporaryFile()",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-07")
        self.assertEqual({f.target for f in hits}, {"files.py:4", "files.py:9"})
        self.assertTrue(all(f.severity == Severity.MEDIUM for f in hits))

    def test_code08_template_injection_and_xss(self) -> None:
        self.write_files({
            "views.py": "\n".join([
                "from flask import render_template_string",
                "def a(name):",
                "    return render_template_string(name)",
            ]),
            "web.js": "el.innerHTML = data;\nReact.createElement('div', { dangerouslySetInnerHTML: { __html: data } });\ndocument.write(x);\nel.textContent = data;\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-08")
        targets = {f.target for f in hits}
        self.assertIn("views.py:3", targets)
        self.assertIn("web.js:1", targets)
        self.assertIn("web.js:2", targets)
        self.assertIn("web.js:3", targets)
        self.assertNotIn("web.js:4", targets)

    def test_code09_debug_config(self) -> None:
        self.write_files({
            "app.py": "def main(app):\n    app.run(debug=True)\n",
            ".env": "DEBUG=true\n",
            "prod.env": "FLASK_DEBUG=0\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-09")
        targets = {f.target for f in hits}
        self.assertIn("app.py:2", targets)
        self.assertIn(".env:1", targets)
        self.assertNotIn("prod.env:1", targets)

    def test_code10_log_leak(self) -> None:
        self.write_files({
            "log.py": "\n".join([
                "import logging",
                "def a(user):",
                "    print(user.password)",
                "def b(user):",
                "    logging.info('login %s', user.secret)",
                "def c(user):",
                "    print(user.name)",
                "def d(config):",
                "    logging.info('admin enabled: %s', bool(config.admin_token))",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-10")
        self.assertEqual({f.target for f in hits}, {"log.py:3", "log.py:5"})
        self.assertTrue(any("password" in f.message for f in hits))
        self.assertFalse(any("name" in f.message for f in hits))

    def test_code11_weak_random(self) -> None:
        self.write_files({
            "rnd.py": "\n".join([
                "import random",
                "def a():",
                "    token = random.random()",
                "    return token",
                "def b():",
                "    session_key = random.randint(1, 100)",
                "    return session_key",
                "def c():",
                "    idx = random.randint(1, 10)",
                "    return idx",
                "def d():",
                "    import secrets",
                "    token = secrets.token_hex(16)",
                "    return token",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-11")
        self.assertEqual({f.target for f in hits}, {"rnd.py:3", "rnd.py:6"})

    def test_code13_silent_exception(self) -> None:
        self.write_files({
            "err.py": "\n".join([
                "import logging",
                "def a(x):",
                "    try:",
                "        return int(x)",
                "    except ValueError:",
                "        pass",
                "def b(x):",
                "    try:",
                "        return int(x)",
                "    except Exception:",
                "        ...",
                "def c(x):",
                "    try:",
                "        return int(x)",
                "    except ValueError:",
                "        logging.warning('bad input')",
                "        return 0",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-13")
        self.assertEqual({f.target for f in hits}, {"err.py:5", "err.py:10"})
        self.assertTrue(all(f.severity == Severity.LOW for f in hits))

    def test_code14_dynamic_import(self) -> None:
        self.write_files({
            "dyn.py": "\n".join([
                "import importlib",
                "def a(name):",
                "    return __import__(name)",
                "def b(name):",
                "    return importlib.import_module(name)",
                "def safe():",
                "    return __import__('json'), importlib.import_module('json')",
            ]),
        })
        report = self.audit()
        hits = self.hits(report, "CODE-14")
        self.assertEqual({f.target for f in hits}, {"dyn.py:3", "dyn.py:5"})
        self.assertTrue(all(f.severity == Severity.MEDIUM for f in hits))


class DependenciesTests(CodeAuditBase):
    def test_code12_unpinned_requirements(self) -> None:
        self.write_files({
            "requirements.txt": "\n".join([
                "# comment",
                "-r base.txt",
                "requests>=2.0",
                "flask==3.0.0",
                "django~=4.2",
                "numpy==1.26.*",
                "uvicorn  # web server",
                "httpx==0.27.0 ; python_version >= '3.9'",
            ]),
            "sub/requirements-dev.txt": "pytest==8.0.0\nblack\n",
            "README.md": "requests\n",
        })
        report = self.audit()
        hits = self.hits(report, "CODE-12")
        by_target = {f.target: f for f in hits}
        self.assertEqual(set(by_target), {"requirements.txt", "sub/requirements-dev.txt"})
        self.assertIn("4 个未固定", by_target["requirements.txt"].message)
        self.assertIn("1 个未固定", by_target["sub/requirements-dev.txt"].message)
        self.assertTrue(all(f.severity == Severity.LOW for f in hits))


class RobustnessTests(CodeAuditBase):
    def test_syntax_error_binary_and_unsupported(self) -> None:
        self.write_files({
            "broken.py": "def broken(:\n    pass\n",
            "good.py": "def run(x):\n    return eval(x)\n",
        })
        (self.root / "blob.bin").write_bytes(b"\x00\x01\x02")
        report = self.audit()
        self.assertTrue(any("语法错误" in note for note in report.notes))
        self.assertIn("CODE-02", {f.rule_id for f in report.findings})
        self.assertEqual(report.scanned.get("syntax_errors"), 1)

        unsupported = self.root / "notes.xyz"
        unsupported.write_text("hello", encoding="utf-8")
        with self.assertRaises(AuditInputError):
            CodeAuditor().audit(unsupported)
        with self.assertRaises(AuditInputError):
            CodeAuditor().audit(self.root / "missing.py")
        single = self.root / "good.py"
        single_report = CodeAuditor().audit(single)
        self.assertEqual([f.target for f in single_report.findings], ["good.py:2"])

    def test_limits_exclusions_and_symlinks(self) -> None:
        self.write_files({
            "app.py": "import hashlib\n" + "\n".join(f"def f{i}(x):\n    return eval(x)" for i in range(5)) + "\n",
            "skipme/evil.py": "def bad(x):\n    return eval(x)\n",
            "node_modules/pkg/index.js": "el.innerHTML = x;\n",
            "big.py": "x = '" + "A" * 5000 + "'\n",
        })
        policy = CodeAuditPolicy(max_file_bytes=1000, excluded_dirs=("node_modules", "skipme"))
        report = self.audit(policy)
        self.assertTrue(report.findings)
        self.assertEqual(report.scanned.get("skipped_large"), 1)
        self.assertFalse(any(f.target.startswith("skipme") for f in report.findings))
        self.assertFalse(any(f.target.startswith("node_modules") for f in report.findings))

        limited = self.audit(CodeAuditPolicy(max_file_bytes=1000, max_findings=2, excluded_dirs=("node_modules", "skipme")))
        self.assertLessEqual(len(limited.findings), 2)
        self.assertTrue(any("上限" in note for note in limited.notes))

        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        outside_file = Path(outside.name) / "outside.py"
        outside_file.write_text("def x(y):\n    return eval(y)\n", encoding="utf-8")
        link = self.root / "link.py"
        try:
            os.symlink(outside_file, link)
        except (OSError, NotImplementedError):
            return
        report2 = self.audit(CodeAuditPolicy(max_file_bytes=1000))
        self.assertFalse(any(f.target.startswith("link.py") for f in report2.findings))

    def test_policy_validation(self) -> None:
        for kwargs in ({"max_file_bytes": 0}, {"max_files": True}, {"max_findings": -1}, {"excluded_dirs": "abc"}):
            with self.assertRaises(ValueError):
                CodeAuditPolicy(**kwargs)

    def test_empty_directory_and_report_escaping(self) -> None:
        report = CodeAuditor().audit(self.root, subject="对象\n## 伪造标题", audit_id="CODE-EMPTY")
        self.assertEqual(report.findings, [])
        self.assertIs(report.verdict, AuditVerdict.PASS)
        md = render_report(report)
        self.assertNotIn("\n## 伪造标题", md)
        self.assertTrue(any("未发现可扫描" in note for note in report.notes))

    def test_ledger_recording_and_no_secret_leak(self) -> None:
        self.write_files({
            "app.py": "API_TOKEN = '" + SECRET + "'\ndef run(x):\n    return eval(x)\n",
        })
        ledger_path = self.root / "audit.db"
        ledger = Ledger(ledger_path)
        try:
            report = CodeAuditor().audit(self.root, audit_id="CODE-LEDGER", ledger=ledger)
            events = ledger.events("CODE-LEDGER")
            self.assertEqual(len(events), len(report.findings) + 1)
            self.assertEqual(events[-1]["event_type"], "CODE_AUDIT_COMPLETED")
            self.assertEqual(events[-1]["payload"]["digest"], report.digest)
            self.assertTrue(ledger.verify_chain())
            self.assertNotIn(SECRET, str(events))
            self.assertTrue(any(e["event_type"] == "CODE_AUDIT_FINDING" for e in events))
        finally:
            ledger.close()
        self.assertTrue(ledger_path.exists())

    def test_rule_metadata_complete(self) -> None:
        self.assertEqual(len(RULE_MAP), 14)
        for rule_id, (rid, category, title, remediation, cwe) in RULE_MAP.items():
            self.assertEqual(rule_id, rid)
            self.assertTrue(category and title and remediation)
            self.assertTrue(cwe.startswith("CWE-"))


if __name__ == "__main__":
    unittest.main()
