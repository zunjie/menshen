"""门神日志安全审计单元测试（LOG-01 ~ LOG-14）。

运行：python -m unittest discover -s tests -p "test_*.py" -v
测试探针（证件号/手机号/邮箱/凭据）均在运行时拼装，源码内不保留可识别字面量。
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from menshen.audit import AuditDomain, AuditInputError, AuditVerdict, render_report
from menshen.ledger import Ledger
from menshen.logaudit import (
    LOG_RULE_MAP,
    SCHEMA,
    LogAuditPolicy,
    LogAuditor,
    main,
)
from menshen.models import Severity

SECRET_PROBE = "Zx9" + "Qw8" + "Er7" + "Ty6"
PHONE_PROBE = "".join(["138", "1234", "5678"])
EMAIL_PROBE = "ops" + "@" + "example.com"
ID_PROBE = "".join(["110101", "19900307", "4567"])
BANK_PROBE = "".join(["622202", "1234567890123"])
NOW = lambda: datetime(2026, 12, 30, 10, 0, 0)  # noqa: E731
ALL_TYPES = ("auth", "audit", "security", "network", "db", "app", "cloud")


def clean_source(name: str = "auth-log", stype: str = "auth", **overrides) -> dict:
    source = {
        "name": name,
        "type": stype,
        "enabled": True,
        "retention_days": 180,
        "integrity": {"enabled": True, "algorithm": "hash_chain"},
        "forwarded_to": "siem.internal:6514",
        "transport": {"protocol": "tls", "tls": True},
        "encryption": {"enabled": True, "algorithm": "aes-256-gcm"},
        "access": {"public": False, "anonymous": False, "principals": ["sec-ops"], "least_privilege": True},
        "time_sync": True,
        "level": "info",
    }
    source.update(overrides)
    return source


def clean_pkg(**overrides) -> dict:
    package = {
        "schema": SCHEMA,
        "subject": "单测日志平台",
        "environment": "production",
        "sources": [clean_source(f"{stype}-log", stype) for stype in ALL_TYPES],
        "samples": [
            {"timestamp": "2026-12-30T10:00:00+08:00", "actor": "u:alice", "action": "login", "result": "success"}
        ],
        "alerts": [{"name": "failed-login", "enabled": True}],
        "log_management_audited": True,
    }
    package.update(overrides)
    return package


def run(pkg, **kwargs):
    return LogAuditor(now=NOW).audit(pkg, **kwargs)


def by_rule(report, rule_id: str) -> list:
    return [f for f in report.findings if f.rule_id == rule_id]


def one_source(stype: str = "auth", **overrides) -> dict:
    return clean_pkg(sources=[clean_source(f"{stype}-log", stype, **overrides)])


class LogAuditCleanAndCommonTests(unittest.TestCase):
    def test_clean_package_passes_and_runs_all_rules(self) -> None:
        report = run(clean_pkg())
        self.assertIs(report.verdict, AuditVerdict.PASS)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.rules_checked, [f"LOG-{i:02d}" for i in range(1, 15)])
        self.assertEqual(report.skipped_rules, {})
        self.assertEqual(report.domain, AuditDomain.LOG)
        self.assertEqual(report.counts["total"], 0)
        self.assertEqual(report.pending_verification, 0)

    def test_rule_metadata_complete(self) -> None:
        self.assertEqual(len(LOG_RULE_MAP), 14)
        self.assertEqual(sorted(LOG_RULE_MAP), [f"LOG-{i:02d}" for i in range(1, 15)])
        categories = set()
        for rule_id, (rid, category, title, remediation, cwe) in LOG_RULE_MAP.items():
            self.assertEqual(rule_id, rid)
            self.assertTrue(title and remediation)
            self.assertTrue(cwe.startswith("CWE-"), f"{rid} 缺少 CWE")
            categories.add(category)
        self.assertEqual(len(categories), 14)

    def test_audit_id_prefix(self) -> None:
        report = run(clean_pkg())
        self.assertTrue(report.audit_id.startswith("LOG-20261230-100000-"))

    def test_bad_package_raises_input_error(self) -> None:
        with self.assertRaises(AuditInputError):
            run({"schema": "menshen.log_audit/v0"})
        with self.assertRaises(AuditInputError):
            LogAuditor().audit(["not", "a", "mapping"])  # type: ignore[arg-type]

    def test_policy_validation(self) -> None:
        LogAuditPolicy()
        with self.assertRaises(ValueError):
            LogAuditPolicy(min_retention_days=0)
        with self.assertRaises(ValueError):
            LogAuditPolicy(max_sample_events=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LogAuditPolicy(min_retention_days=30, short_retention_days=60)
        report = LogAuditor(policy=LogAuditPolicy(min_retention_days=365), now=NOW).audit(clean_pkg())
        self.assertTrue(any(f.rule_id == "LOG-03" and f.severity is Severity.MEDIUM for f in report.findings))

    def test_empty_package_is_fail_with_skipped_rules(self) -> None:
        report = run({})
        self.assertIs(report.verdict, AuditVerdict.FAIL)
        self.assertTrue(any(f.rule_id == "LOG-01" and f.severity is Severity.HIGH for f in by_rule(report, "LOG-01")))
        self.assertTrue(any(f.rule_id == "LOG-02" and f.severity is Severity.HIGH for f in by_rule(report, "LOG-02")))
        for rule_id in ("LOG-03", "LOG-04", "LOG-05", "LOG-06", "LOG-07", "LOG-08", "LOG-09", "LOG-10", "LOG-11"):
            self.assertIn(rule_id, report.skipped_rules)
        for rule_id in ("LOG-12", "LOG-13", "LOG-14"):
            self.assertIn(rule_id, report.rules_checked)

    def test_malformed_sources_are_tolerated(self) -> None:
        report = run(clean_pkg(sources="oops"))
        self.assertIn("sources 字段不是数组，已跳过", " ".join(report.notes))
        report = run(clean_pkg(sources=[1, "x", clean_source()]))
        self.assertTrue(any("非对象条目" in note for note in report.notes))
        self.assertEqual(report.scanned["log_sources"], 1)

    def test_markdown_injection_is_escaped(self) -> None:
        source = clean_source(name="evil\n## 2. 审计结论", enabled=False)
        report = run(clean_pkg(sources=[source]))
        rendered = render_report(report)
        self.assertEqual(rendered.count("## 2. 审计结论"), 1)
        data = json.dumps(report.to_dict(), ensure_ascii=False)
        self.assertIn("evil", data)
        self.assertNotIn("evil\n##", data)


class LogRuleTests(unittest.TestCase):
    def test_log01_collection_disabled(self) -> None:
        report = run(one_source("auth", enabled=False))
        finding = by_rule(report, "LOG-01")[0]
        self.assertIs(finding.severity, Severity.HIGH)
        self.assertIn("未启用", finding.message)
        report = run(one_source("app", enabled=False))
        self.assertIs(by_rule(report, "LOG-01")[0].severity, Severity.MEDIUM)
        report = run(one_source("auth", status="stopped"))
        self.assertIn("LOG-01", report.rules_checked)
        report = run(one_source("auth", enabled="maybe"))
        finding = by_rule(report, "LOG-01")[0]
        self.assertTrue(finding.needs_manual)
        self.assertIs(finding.severity, Severity.LOW)

    def test_log02_coverage(self) -> None:
        report = run(one_source("auth"))
        findings = by_rule(report, "LOG-02")
        high = [f for f in findings if f.severity is Severity.HIGH]
        medium = [f for f in findings if f.severity is Severity.MEDIUM]
        self.assertEqual(len(high), 2)
        self.assertEqual(len(medium), 4)
        self.assertTrue(all("audit" in f.message or "security" in f.message for f in high))
        # 类型别名计入覆盖
        aliases = clean_pkg(
            sources=[
                clean_source("a", "authentication"),
                clean_source("b", "audit_log"),
                clean_source("c", "firewall"),
                clean_source("d", "database"),
                clean_source("e", "application"),
                clean_source("f", "k8s"),
                clean_source("g", "security"),
            ]
        )
        self.assertEqual(by_rule(run(aliases), "LOG-02"), [])

    def test_log03_retention_boundaries(self) -> None:
        source = clean_source()
        del source["retention_days"]
        pkg = clean_pkg(sources=[source])
        pkg.pop("retention_days", None)
        finding = by_rule(run(pkg), "LOG-03")[0]
        self.assertTrue(finding.needs_manual)
        self.assertIs(finding.severity, Severity.LOW)

        report = run(one_source(retention_days=10))
        self.assertIs(by_rule(report, "LOG-03")[0].severity, Severity.HIGH)
        report = run(one_source(retention_days=90))
        self.assertIs(by_rule(report, "LOG-03")[0].severity, Severity.MEDIUM)
        self.assertEqual(by_rule(run(one_source(retention_days=180)), "LOG-03"), [])
        report = run(one_source(retention_days="bad"))
        self.assertTrue(by_rule(report, "LOG-03")[0].needs_manual)
        report = run(one_source(retention_days=0))
        self.assertTrue(by_rule(report, "LOG-03")[0].needs_manual)
        # 全局默认留存生效
        source = clean_source()
        del source["retention_days"]
        report = run(clean_pkg(sources=[source], retention_days=90))
        self.assertIs(by_rule(report, "LOG-03")[0].severity, Severity.MEDIUM)

    def test_log04_integrity(self) -> None:
        self.assertIs(by_rule(run(one_source(integrity="none")), "LOG-04")[0].severity, Severity.MEDIUM)
        self.assertIs(by_rule(run(one_source(integrity="md5")), "LOG-04")[0].severity, Severity.MEDIUM)
        self.assertIs(by_rule(run(one_source(integrity={"enabled": False})), "LOG-04")[0].severity, Severity.MEDIUM)
        self.assertEqual(by_rule(run(one_source(integrity="sha256")), "LOG-04"), [])
        source = clean_source()
        del source["integrity"]
        finding = by_rule(run(clean_pkg(sources=[source])), "LOG-04")[0]
        self.assertTrue(finding.needs_manual)

    def test_log05_transport(self) -> None:
        report = run(one_source("app", transport={"protocol": "udp", "tls": False}))
        self.assertIs(by_rule(report, "LOG-05")[0].severity, Severity.MEDIUM)
        report = run(one_source("auth", transport={"protocol": "udp", "tls": False}))
        self.assertIs(by_rule(report, "LOG-05")[0].severity, Severity.HIGH)
        report = run(one_source("auth", transport="syslog"))
        self.assertIs(by_rule(report, "LOG-05")[0].severity, Severity.HIGH)
        report = run(one_source("auth", transport="tls"))
        self.assertEqual(by_rule(report, "LOG-05"), [])
        source = clean_source()
        del source["transport"]
        finding = by_rule(run(clean_pkg(sources=[source])), "LOG-05")[0]
        self.assertTrue(finding.needs_manual)
        source = clean_source()
        del source["transport"]
        del source["forwarded_to"]
        self.assertEqual(by_rule(run(clean_pkg(sources=[source])), "LOG-05"), [])

    def test_log06_encryption(self) -> None:
        self.assertIs(by_rule(run(one_source("app", encryption=False)), "LOG-06")[0].severity, Severity.MEDIUM)
        self.assertIs(by_rule(run(one_source("auth", encryption=False)), "LOG-06")[0].severity, Severity.HIGH)
        self.assertIs(by_rule(run(one_source(encryption={"enabled": True, "algorithm": "3des"})), "LOG-06")[0].severity, Severity.MEDIUM)
        self.assertIs(by_rule(run(one_source(encryption={"enabled": True, "algorithm": "aes-128-ecb"})), "LOG-06")[0].severity, Severity.MEDIUM)
        finding = by_rule(run(one_source(encryption={"enabled": True})), "LOG-06")[0]
        self.assertTrue(finding.needs_manual)
        source = clean_source()
        del source["encryption"]
        self.assertTrue(by_rule(run(clean_pkg(sources=[source])), "LOG-06")[0].needs_manual)

    def test_log07_access(self) -> None:
        report = run(one_source(access={"public": True, "least_privilege": True}))
        self.assertIs(by_rule(report, "LOG-07")[0].severity, Severity.HIGH)
        report = run(one_source(access={"anonymous": True, "least_privilege": True}))
        self.assertIs(by_rule(report, "LOG-07")[0].severity, Severity.HIGH)
        report = run(one_source(access={"principals": ["*"], "least_privilege": True}))
        self.assertIs(by_rule(report, "LOG-07")[0].severity, Severity.HIGH)
        report = run(one_source(access={"least_privilege": False}))
        self.assertIs(by_rule(report, "LOG-07")[0].severity, Severity.MEDIUM)
        source = clean_source()
        del source["access"]
        source["public"] = True
        source["least_privilege"] = True
        self.assertIs(by_rule(run(clean_pkg(sources=[source])), "LOG-07")[0].severity, Severity.HIGH)
        report = run(one_source(access="open"))
        self.assertTrue(by_rule(report, "LOG-07")[0].needs_manual)
        source = clean_source()
        del source["access"]
        self.assertTrue(by_rule(run(clean_pkg(sources=[source])), "LOG-07")[0].needs_manual)

    def test_log08_time_sync(self) -> None:
        self.assertIs(by_rule(run(one_source(time_sync=False)), "LOG-08")[0].severity, Severity.MEDIUM)
        self.assertIs(by_rule(run(one_source(time_sync={"ntp": False})), "LOG-08")[0].severity, Severity.MEDIUM)
        self.assertEqual(by_rule(run(one_source(time_sync={"ntp": True})), "LOG-08"), [])
        source = clean_source()
        del source["time_sync"]
        self.assertTrue(by_rule(run(clean_pkg(sources=[source])), "LOG-08")[0].needs_manual)

    def test_log09_sensitive_samples_without_raw_values(self) -> None:
        samples = [
            "login failed token=" + SECRET_PROBE,
            "user phone " + PHONE_PROBE,
            "mail " + EMAIL_PROBE,
            "id " + ID_PROBE,
            "card " + BANK_PROBE,
        ]
        report = run(clean_pkg(samples=samples))
        findings = by_rule(report, "LOG-09")
        severities = sorted(f.severity.value for f in findings)
        self.assertEqual(severities, sorted(["critical", "medium", "medium", "high", "high"]))
        self.assertTrue(all("仅统计数量，未保存原值" in f.message for f in findings))
        blob = json.dumps(report.to_dict(), ensure_ascii=False) + render_report(report)
        for probe in (SECRET_PROBE, PHONE_PROBE, EMAIL_PROBE, ID_PROBE, BANK_PROBE):
            self.assertNotIn(probe, blob)
        self.assertIn("samples_scanned", report.scanned)
        self.assertEqual(report.scanned["samples_scanned"], 5)

    def test_log10_log_injection_and_control_chars(self) -> None:
        samples = [
            "normal line",
            "forged\r\n2026-12-30 admin action=grant",
            "ansi \x1b[31mred",
            "encoded %0D%0Aline",
        ]
        report = run(clean_pkg(samples=samples))
        finding = by_rule(report, "LOG-10")[0]
        self.assertIs(finding.severity, Severity.MEDIUM)
        self.assertIn("3 条", finding.message)
        self.assertEqual(by_rule(run(clean_pkg()), "LOG-10"), [])

    def test_log11_audit_fields(self) -> None:
        samples = [
            {"timestamp": "2026-12-30T10:00:00Z", "actor": "u:a", "action": "login", "result": "success"},
            {"timestamp": "2026-12-30T10:01:00Z", "action": "login"},
            '{"ts":"2026-12-30T10:02:00Z","user":"u:b","event":"query","status":"ok"}',
            "plain text line",
        ]
        report = run(clean_pkg(samples=samples))
        findings = by_rule(report, "LOG-11")
        messages = [f.message for f in findings]
        self.assertTrue(any("actor" in m for m in messages))
        self.assertTrue(any("result" in m for m in messages))
        unstructured = [f for f in findings if f.needs_manual]
        self.assertEqual(len(unstructured), 1)
        self.assertIn("1 条", unstructured[0].message)
        self.assertEqual(report.scanned["structured_events"], 3)
        self.assertEqual(report.scanned["unstructured_samples"], 1)

    def test_log12_alerts(self) -> None:
        pkg = clean_pkg()
        pkg.pop("alerts")
        report = run(pkg)
        self.assertIs(by_rule(report, "LOG-12")[0].severity, Severity.MEDIUM)
        self.assertEqual(by_rule(run(clean_pkg(alerts=[])), "LOG-12")[0].severity, Severity.MEDIUM)
        report = run(clean_pkg(alerts=[{"name": "rule-a", "enabled": False}]))
        findings = by_rule(report, "LOG-12")
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("rule-a" in f.message for f in findings))
        self.assertEqual(by_rule(run(clean_pkg(alerts={"rule-a": {"enabled": True}})), "LOG-12"), [])
        report = run(clean_pkg(alerts="bad"))
        self.assertTrue(by_rule(report, "LOG-12")[0].needs_manual)

    def test_log13_debug_level_and_non_prod(self) -> None:
        report = run(one_source(level="debug"))
        self.assertIs(by_rule(report, "LOG-13")[0].severity, Severity.MEDIUM)
        report = run(clean_pkg(debug=True))
        self.assertTrue(any(f.target == "全局日志配置" for f in by_rule(report, "LOG-13")))
        report = run(clean_pkg(environment="dev", sources=[clean_source(level="debug")]))
        self.assertIn("LOG-13", report.skipped_rules)
        self.assertNotIn("LOG-13", report.rules_checked)
        self.assertEqual(by_rule(report, "LOG-13"), [])

    def test_log14_management_and_tamper_events(self) -> None:
        report = run(clean_pkg(log_management_audited=False))
        self.assertIs(by_rule(report, "LOG-14")[0].severity, Severity.MEDIUM)
        pkg = clean_pkg()
        pkg.pop("log_management_audited")
        finding = by_rule(run(pkg), "LOG-14")[0]
        self.assertTrue(finding.needs_manual)
        tamper_samples = [
            {"timestamp": "2026-12-30T10:00:00Z", "actor": "u:ops", "action": "clear_logs", "result": "success"},
            {"timestamp": "2026-12-30T10:01:00Z", "actor": "u:ops", "action": "DELETE-LOG", "result": "succeeded"},
            {"timestamp": "2026-12-30T10:02:00Z", "actor": "u:ops", "action": "stop_logging", "result": "failed"},
        ]
        report = run(clean_pkg(samples=tamper_samples))
        high = [f for f in by_rule(report, "LOG-14") if f.severity is Severity.HIGH]
        self.assertEqual(len(high), 1)
        self.assertIn("2 条", high[0].message)
        report = run(clean_pkg(log_management={"audited": True}))
        self.assertEqual(by_rule(report, "LOG-14"), [])

    def test_sample_cap_policy(self) -> None:
        samples = [
            {"timestamp": "2026-12-30T10:00:00Z", "actor": "u:a", "action": "login", "result": "success"}
        ] * 5
        policy = LogAuditPolicy(max_sample_events=2)
        report = LogAuditor(policy=policy, now=NOW).audit(clean_pkg(samples=samples))
        self.assertEqual(report.scanned["log_samples"], 2)
        self.assertTrue(any("超过上限" in note for note in report.notes))


class LogAuditLedgerAndCliTests(unittest.TestCase):
    def test_ledger_records_findings_and_summary_without_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "audit.db")
            try:
                pkg = one_source("auth", enabled=False, retention_days=10)
                pkg["samples"] = ["login failed token=" + SECRET_PROBE]
                report = run(pkg, ledger=ledger)
                events = ledger.events()
                types = [event["event_type"] for event in events]
                self.assertIn("LOG_AUDIT_FINDING", types)
                self.assertIn("LOG_AUDIT_COMPLETED", types)
                self.assertEqual(types.count("LOG_AUDIT_FINDING"), len(report.findings))
                dumped = json.dumps(events, ensure_ascii=False, default=str)
                self.assertNotIn(SECRET_PROBE, dumped)
                checked = ledger.verify_all()
                self.assertTrue(checked["chain_ok"])
                self.assertTrue(checked["snapshots_ok"])
            finally:
                ledger.close()

    def test_cli_exit_codes_and_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            clean_path = base / "clean.json"
            clean_path.write_text(json.dumps(clean_pkg(), ensure_ascii=False), encoding="utf-8")
            out_dir = base / "reports"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(["--package", str(clean_path), "--out", str(out_dir), "--no-ledger"])
            self.assertEqual(code, 0)
            self.assertIn("pass", stdout.getvalue())
            self.assertTrue(list(out_dir.glob("LOG-*.md")))
            self.assertTrue(list(out_dir.glob("LOG-*.json")))

            risky_path = base / "risky.json"
            risky = one_source("auth", enabled=False, transport={"protocol": "udp", "tls": False})
            risky_path.write_text(json.dumps(risky, ensure_ascii=False), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(["--package", str(risky_path), "--out", str(out_dir), "--no-ledger"])
            self.assertEqual(code, 1)

            bad_path = base / "bad.json"
            bad_path.write_text("{not json", encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(["--package", str(bad_path), "--out", str(out_dir), "--no-ledger"])
            self.assertEqual(code, 2)
            self.assertIn("输入错误", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
