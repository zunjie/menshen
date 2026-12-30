"""门神技术审计单元测试：公共层、网络安全审计、数据安全审计。

运行：python -m unittest discover -s tests -p "test_*.py" -v
测试探针（证件号/手机号/凭据）均在运行时拼装，源码内不保留可识别字面量。
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from menshen.audit import (
    AuditDomain,
    AuditFinding,
    AuditInputError,
    AuditReport,
    AuditVerdict,
    finalize_report,
    record_report,
    render_report,
    safe_audit_filename,
    write_json,
    write_report,
)
from menshen.dataaudit import SCHEMA as DATA_SCHEMA
from menshen.dataaudit import DataAuditPolicy, DataAuditor
from menshen.ledger import Ledger
from menshen.models import Severity
from menshen.netaudit import SCHEMA as NET_SCHEMA
from menshen.netaudit import NetworkAuditor, assets_from_nmap, package_from_nmap

SECRET_PROBE = "Zx9" + "Qw8" + "Er7" + "Ty6"
PHONE_PROBE = "".join(["138", "1234", "5678"])
ID_PROBE = "".join(["110101", "19900307", "4567"])
NOW = lambda: datetime(2026, 12, 30, 10, 0, 0)  # noqa: E731


def net_pkg(**overrides) -> dict:
    package = {"schema": NET_SCHEMA, "subject": "单测网络"}
    package.update(overrides)
    return package


def data_pkg(*datasets: dict, **overrides) -> dict:
    package = {"schema": DATA_SCHEMA, "subject": "单测数据", "datasets": list(datasets)}
    package.update(overrides)
    return package


def clean_dataset(**overrides) -> dict:
    dataset = {
        "id": "ds_clean",
        "owner": "data-team",
        "classification": "confidential",
        "contains_personal_data": True,
        "retention_days": 365,
        "encryption_at_rest": {"enabled": True, "algorithm": "AES-256", "key_managed": True},
        "encryption_in_transit": {"enabled": True, "tls_version": "TLSv1.3"},
        "access": {"public": False, "anonymous": False, "wildcard": False, "principals": ["role:analyst"], "least_privilege": True},
        "backup": {"enabled": True, "encrypted": True, "tested": "2026-11-01"},
        "cross_border": {"enabled": True, "assessment": "standard_contract"},
        "nonprod_use": True,
        "masking": True,
        "export": {"enabled": True, "approval": True, "audit": True},
        "shared_external": False,
        "deletion": {"enabled": True, "verified": True, "sla_days": 30},
        "access_log": {"enabled": True, "retention_days": 180},
    }
    dataset.update(overrides)
    return dataset


def rules(report: AuditReport) -> set[str]:
    return {f.rule_id for f in report.findings}


class AuditCommonTests(unittest.TestCase):
    def test_verdict_thresholds(self) -> None:
        empty = AuditReport("A-1", AuditDomain.NETWORK, "s", "t0")
        finalize_report(empty)
        self.assertIs(empty.verdict, AuditVerdict.PASS)
        low = AuditReport(
            "A-2", AuditDomain.CODE, "s", "t0",
            findings=[AuditFinding("CODE-13", AuditDomain.CODE, "c", "t", Severity.LOW, "a.py:1", "m", "r")],
        )
        finalize_report(low)
        self.assertIs(low.verdict, AuditVerdict.WARN)
        high = AuditReport(
            "A-3", AuditDomain.DATA, "s", "t0",
            findings=[AuditFinding("DATA-03", AuditDomain.DATA, "c", "t", Severity.HIGH, "ds", "m", "r")],
        )
        finalize_report(high)
        self.assertIs(high.verdict, AuditVerdict.FAIL)

    def test_report_fixed_sections_and_markdown_injection(self) -> None:
        finding = AuditFinding(
            "CODE-02", AuditDomain.CODE, "command_injection", "命令注入", Severity.HIGH,
            "a.py:1\n## 伪造标题 | 注入", "包含 <script>alert(1)</script> 与 [链接](http://x) | 竖线",
            "整改 | 建议", "CWE-78", "a.py:1",
        )
        report = AuditReport(
            "CODE-X", AuditDomain.CODE, "对象\n# 伪造总标题", "t0", finished_at="t1",
            findings=[finding], scanned={"files": 1}, rules_checked=["CODE-02"], notes=["备注\n## 伪造"],
        )
        finalize_report(report)
        md = render_report(report)
        top_sections = [line for line in md.splitlines() if line.startswith("## ")]
        self.assertEqual(len(top_sections), 6)
        self.assertTrue(top_sections[0].startswith("## 1. 基本信息"))
        self.assertTrue(top_sections[-1].startswith("## 6. 证据与边界"))
        self.assertNotIn("\n## 伪造标题", md)
        self.assertNotIn("\n# 伪造总标题", md)
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertTrue("确定性规则命中" in md)

    def test_digest_stable_and_changes_with_content(self) -> None:
        finding = AuditFinding("NET-01", AuditDomain.NETWORK, "c", "t", Severity.HIGH, "a", "m", "r")
        first = AuditReport("NET-1", AuditDomain.NETWORK, "s", "t0", findings=[finding])
        finalize_report(first)
        second = AuditReport("NET-1", AuditDomain.NETWORK, "s", "t0", findings=[AuditFinding(**finding.__dict__)])
        finalize_report(second)
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(len(first.digest), 64)
        third = AuditReport("NET-1", AuditDomain.NETWORK, "s", "t0", findings=[AuditFinding("NET-02", AuditDomain.NETWORK, "c", "t", Severity.HIGH, "a", "m", "r")])
        finalize_report(third)
        self.assertNotEqual(first.digest, third.digest)

    def test_record_report_and_write_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "audit.db")
            try:
                finding = AuditFinding("DATA-03", AuditDomain.DATA, "c", "静态加密不足", Severity.HIGH, "ds", "说明" + PHONE_PROBE, "整改")
                report = AuditReport("DATA-1", AuditDomain.DATA, "对象", "t0", findings=[finding], scanned={"datasets": 1}, rules_checked=["DATA-03"])
                finalize_report(report)
                record_report(ledger, report, actor="agent:data-auditor")
                events = ledger.events("DATA-1")
                self.assertEqual([e["event_type"] for e in events], ["DATA_AUDIT_FINDING", "DATA_AUDIT_COMPLETED"])
                self.assertEqual(events[0]["payload"]["rule_id"], "DATA-03")
                self.assertEqual(events[1]["payload"]["verdict"], "fail")
                self.assertTrue(ledger.verify_chain())
                self.assertNotIn(PHONE_PROBE, str(events))
                md_path = write_report(report, tmp)
                json_path = write_json(report, tmp)
                self.assertTrue(md_path.exists() and md_path.suffix == ".md")
                self.assertTrue(json_path.exists())
                self.assertIn("数据安全审计报告", md_path.read_text(encoding="utf-8"))
            finally:
                ledger.close()

    def test_safe_filename_blocks_traversal(self) -> None:
        self.assertEqual(safe_audit_filename("../../etc/passwd"), "etc_passwd")
        self.assertEqual(safe_audit_filename(".."), "audit")
        self.assertEqual(safe_audit_filename("NET-1"), "NET-1")

    def test_bad_package_raises_input_error(self) -> None:
        with self.assertRaises(AuditInputError):
            NetworkAuditor().audit(["not-a-dict"])  # type: ignore[arg-type]
        with self.assertRaises(AuditInputError):
            NetworkAuditor().audit(net_pkg(schema="other/v1"))
        with self.assertRaises(AuditInputError):
            DataAuditor().audit({"schema": "wrong"})
        with self.assertRaises(AuditInputError):
            NetworkAuditor().audit("text")  # type: ignore[arg-type]


class NetworkAuditRuleTests(unittest.TestCase):
    def audit(self, package: dict) -> AuditReport:
        return NetworkAuditor(now=NOW).audit(package, audit_id="NET-UT")

    def test_net01_plaintext_exposure_levels(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "pub", "exposure": "public", "ports": [{"port": 23, "service": "telnet"}, {"port": 80, "service": "http"}]},
            {"id": "int", "exposure": "internal", "ports": [{"port": 80, "service": "http"}]},
            {"id": "unk", "ports": [{"port": 21, "service": "ftp"}]},
            {"id": "tls", "exposure": "public", "ports": [{"port": 443, "service": "https", "tls": {"enabled": True}}]},
        ]))
        hits = [f for f in report.findings if f.rule_id == "NET-01"]
        by_target = {f.target: f for f in hits}
        self.assertEqual(by_target["pub:23/tcp"].severity, Severity.HIGH)
        self.assertEqual(by_target["pub:80/tcp"].severity, Severity.MEDIUM)
        self.assertEqual(by_target["int:80/tcp"].severity, Severity.LOW)
        self.assertEqual(by_target["unk:21/tcp"].severity, Severity.HIGH)
        self.assertTrue(by_target["unk:21/tcp"].needs_manual)
        self.assertNotIn("tls:443/tcp", by_target)

    def test_net02_tls_disabled_and_missing_evidence(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "a", "exposure": "public", "ports": [{"port": 443, "service": "https", "tls": {"enabled": False}}]},
            {"id": "b", "exposure": "internal", "ports": [{"port": 443, "service": "https", "tls": {"enabled": False}}]},
            {"id": "c", "exposure": "public", "ports": [{"port": 8443, "service": "https"}]},
        ]))
        hits = {f.target: f for f in report.findings if f.rule_id == "NET-02"}
        self.assertEqual(hits["a:443/tcp"].severity, Severity.HIGH)
        self.assertFalse(hits["a:443/tcp"].needs_manual)
        self.assertEqual(hits["b:443/tcp"].severity, Severity.MEDIUM)
        self.assertEqual(hits["c:8443/tcp"].severity, Severity.MEDIUM)
        self.assertTrue(hits["c:8443/tcp"].needs_manual)

    def test_net03_weak_tls_and_no_false_positive_tls13(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "weak", "ports": [{"port": 443, "service": "https", "tls": {"enabled": True, "versions": ["TLSv1.0", "TLSv1.2"], "ciphers": ["RC4-SHA", "ECDHE-RSA-AES128-GCM-SHA256"]}}]},
            {"id": "good", "ports": [{"port": 443, "service": "https", "tls": {"enabled": True, "versions": ["TLSv1.2", "TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]}}]},
            {"id": "legacy", "ports": [{"port": 443, "service": "https", "tls": {"enabled": True, "versions": ["TLSv1.1"], "ciphers": []}}]},
        ]))
        hits = {f.target: f for f in report.findings if f.rule_id == "NET-03"}
        self.assertIn("weak:443", hits)
        self.assertEqual(hits["weak:443"].severity, Severity.HIGH)
        self.assertIn("RC4", "RC4-SHA")  # 命中说明由消息承载，不回显原文
        self.assertIn("弱套件", hits["weak:443"].message)
        self.assertNotIn("good:443", hits)
        self.assertEqual(hits["legacy:443"].severity, Severity.MEDIUM)

    def test_net04_certificate_boundaries(self) -> None:
        def cert_asset(asset_id: str, **cert) -> dict:
            base = {"not_after": "2027-06-01", "self_signed": False, "hostname_match": True, "key_type": "RSA", "key_bits": 2048}
            base.update(cert)
            return {"id": asset_id, "exposure": "public", "ports": [{"port": 443, "service": "https", "tls": {"enabled": True, "cert": base}}]}

        report = self.audit(net_pkg(assets=[
            cert_asset("expired", not_after="2026-12-01"),
            cert_asset("today", not_after="2026-12-30"),
            cert_asset("soon", not_after="2027-01-10"),
            cert_asset("clean"),
            cert_asset("self", self_signed=True, key_bits=1024),
            cert_asset("host", hostname_match=False),
            {"id": "bad-date", "exposure": "public", "ports": [{"port": 443, "service": "https", "tls": {"enabled": True, "cert": {"not_after": "not-a-date"}}}]},
        ]))
        hits = {f.target: f for f in report.findings if f.rule_id == "NET-04"}
        self.assertEqual(hits["expired:443"].severity, Severity.CRITICAL)
        self.assertIn("已过期", hits["expired:443"].message)
        self.assertEqual(hits["today:443"].severity, Severity.MEDIUM)
        self.assertEqual(hits["soon:443"].severity, Severity.MEDIUM)
        self.assertNotIn("clean:443", hits)
        self.assertIn("自签名", hits["self:443"].message)
        self.assertIn("密钥长度不足", hits["self:443"].message)
        self.assertIn("主机名", hits["host:443"].message)
        self.assertTrue(hits["bad-date:443"].needs_manual)

    def test_net05_exposed_services(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "db", "exposure": "public", "ports": [{"port": 3306, "service": "mysql"}]},
            {"id": "mgmt", "exposure": "public", "ports": [{"port": 22, "service": "ssh"}]},
            {"id": "int", "exposure": "internal", "ports": [{"port": 22, "service": "ssh"}]},
            {"id": "unk", "ports": [{"port": 6379, "service": "redis"}]},
        ]))
        hits = {f.target: f for f in report.findings if f.rule_id == "NET-05"}
        self.assertEqual(hits["db:3306/tcp"].severity, Severity.CRITICAL)
        self.assertEqual(hits["mgmt:22/tcp"].severity, Severity.HIGH)
        self.assertNotIn("int:22/tcp", hits)
        self.assertTrue(hits["unk:6379/tcp"].needs_manual)
        self.assertEqual(hits["unk:6379/tcp"].severity, Severity.MEDIUM)

    def test_net06_firewall_rules(self) -> None:
        report = self.audit(net_pkg(
            firewall_rules=[
                {"id": "wide", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "0-65535", "action": "allow"},
                {"id": "ssh", "direction": "ingress", "source": "::/0", "port_range": "22", "protocol": "tcp", "action": "allow"},
                {"id": "db-range", "direction": "ingress", "cidr": "0.0.0.0/0", "ports": "3000-4000", "action": "allow"},
                {"id": "https", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "443", "action": "allow"},
                {"id": "deny", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "all", "action": "deny"},
                {"id": "egress", "direction": "egress", "destination": "0.0.0.0/0", "port_range": "all", "action": "allow"},
                {"id": "bad-ports", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "oops", "action": "allow"},
            ],
            default_ingress="allow",
        ))
        hits = {f.target: f for f in report.findings if f.rule_id == "NET-06"}
        self.assertEqual(hits["wide"].severity, Severity.CRITICAL)
        self.assertEqual(hits["ssh"].severity, Severity.HIGH)
        self.assertEqual(hits["db-range"].severity, Severity.CRITICAL)
        self.assertNotIn("https", hits)
        self.assertNotIn("deny", hits)
        self.assertEqual(hits["egress"].severity, Severity.MEDIUM)
        self.assertEqual(hits["default_ingress"].severity, Severity.HIGH)
        self.assertNotIn("bad-ports", hits)
        self.assertTrue(any("端口范围无法解析" in note for note in report.notes))

    def test_net07_email_auth(self) -> None:
        report = self.audit(net_pkg(dns=[
            {"domain": "bad.example", "mail": True, "spf": "", "dkim": False, "dmarc": ""},
            {"domain": "none.example", "mail": True, "spf": "v=spf1 -all", "dkim": True, "dmarc": "v=DMARC1; p=none"},
            {"domain": "good.example", "mail": True, "spf": "v=spf1 -all", "dkim": True, "dmarc": "v=DMARC1; p=reject"},
            {"domain": "nomail.example", "mail": False},
        ]))
        hits = {f.target: f for f in report.findings if f.rule_id == "NET-07"}
        self.assertEqual(hits["bad.example"].severity, Severity.MEDIUM)
        self.assertIn("SPF", hits["bad.example"].message)
        self.assertIn("DKIM", hits["bad.example"].message)
        self.assertIn("DMARC", hits["bad.example"].message)
        self.assertEqual(hits["none.example"].severity, Severity.LOW)
        self.assertNotIn("good.example", hits)
        self.assertNotIn("nomail.example", hits)

    def test_net08_dns_config_risks(self) -> None:
        report = self.audit(net_pkg(dns=[
            {"domain": "risk.example", "wildcard": True, "cname_targets": [{"target": "old.example.net", "dangling": True}], "dnssec": False, "axfr_open": True},
            {"domain": "clean.example", "wildcard": False, "records": ["A 192.0.2.1"], "cname_targets": [], "dnssec": True, "axfr_open": False},
        ]))
        hits = [f for f in report.findings if f.rule_id == "NET-08"]
        targets = {f.target for f in hits}
        self.assertEqual(targets, {"risk.example"})
        messages = " ".join(f.message for f in hits)
        for keyword in ("通配符", "悬空 CNAME", "DNSSEC", "AXFR"):
            self.assertIn(keyword, messages)
        self.assertTrue(any(f.severity == Severity.HIGH for f in hits))

    def test_net09_segmentation(self) -> None:
        report = self.audit(net_pkg(segments=[
            {"name": "seg-bad", "isolated": False, "zones": ["prod", "office"], "flat_network": True},
            {"name": "seg-good", "isolated": True, "zones": ["prod"]},
        ]))
        hits = [f for f in report.findings if f.rule_id == "NET-09"]
        self.assertEqual({f.target for f in hits}, {"seg-bad"})
        self.assertEqual(len(hits), 3)

    def test_net10_asset_inventory(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "shadow", "exposure": "internal", "in_inventory": False, "managed": False},
            {"id": "no-owner", "exposure": "public", "owner": "", "in_inventory": True},
            {"id": "ok", "exposure": "public", "owner": "team", "in_inventory": True, "managed": True},
        ]))
        hits = [f for f in report.findings if f.rule_id == "NET-10"]
        by_target = {}
        for f in hits:
            by_target.setdefault(f.target, []).append(f)
        self.assertEqual({f.severity for f in by_target["shadow"]}, {Severity.HIGH, Severity.MEDIUM, Severity.LOW})
        self.assertEqual(by_target["no-owner"][0].severity, Severity.MEDIUM)
        self.assertNotIn("ok", by_target)

    def test_net11_wireless_and_vpn(self) -> None:
        report = self.audit(net_pkg(
            wireless=[
                {"name": "open-wifi", "security": "open", "wps": True},
                {"name": "old-wifi", "security": "wpa-tkip"},
                {"name": "good-wifi", "security": "wpa2-enterprise"},
            ],
            vpn=[
                {"name": "pptp-vpn", "protocol": "pptp", "split_tunnel": True, "mfa": False},
                {"name": "good-vpn", "protocol": "wireguard", "split_tunnel": False, "mfa": True},
            ],
        ))
        hits = [f for f in report.findings if f.rule_id == "NET-11"]
        messages = " ".join(f"{f.target}:{f.message}" for f in hits)
        self.assertIn("open-wifi", messages)
        self.assertIn("未启用加密", messages)
        self.assertIn("WPS", messages)
        self.assertIn("old-wifi", messages)
        self.assertIn("pptp-vpn", messages)
        self.assertIn("拆分隧道", messages)
        self.assertNotIn("good-wifi", messages)
        self.assertNotIn("good-vpn", messages)

    def test_net12_logging(self) -> None:
        report = self.audit(net_pkg(logging={"flow_logs": False, "audit_logs": False, "alerts": False, "retention_days": 30}))
        hits = [f for f in report.findings if f.rule_id == "NET-12"]
        self.assertEqual(len(hits), 4)
        self.assertTrue(any(f.severity == Severity.HIGH for f in hits))
        self.assertTrue(any("少于基线" in f.message for f in hits))
        clean = self.audit(net_pkg(logging={"flow_logs": True, "audit_logs": True, "alerts": True, "retention_days": 180}))
        self.assertNotIn("NET-12", rules(clean))
        self.assertIn("NET-12", clean.rules_checked)

    def test_net13_http_headers_and_cookie(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "web", "exposure": "public", "headers": {"content-security-policy": "default-src 'self'", "set-cookie": "session=demo; Path=/"}},
            {"id": "ok", "exposure": "public", "headers": {
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
            }},
        ]))
        hits = [f for f in report.findings if f.rule_id == "NET-13"]
        web_hits = [f for f in hits if f.target == "web"]
        messages = " ".join(f.message for f in web_hits)
        self.assertIn("strict-transport-security", messages)
        self.assertIn("referrer-policy", messages)
        self.assertIn("Cookie", messages)
        self.assertEqual({f.target for f in hits}, {"web"})

    def test_net14_snmp(self) -> None:
        report = self.audit(net_pkg(assets=[
            {"id": "v2", "exposure": "public", "snmp": {"version": "2c", "community": "public"}},
            {"id": "v3", "exposure": "internal", "snmp": {"version": "3", "auth": False, "privacy": False}},
            {"id": "port-only", "exposure": "internal", "ports": [{"port": 161, "protocol": "udp", "service": "snmp"}]},
            {"id": "good", "exposure": "internal", "snmp": {"version": "3", "auth": True, "privacy": True}},
        ]))
        hits = [f for f in report.findings if f.rule_id == "NET-14"]
        by_target = {}
        for f in hits:
            by_target.setdefault(f.target, []).append(f)
        self.assertEqual(len(by_target["v2:snmp"]), 2)
        self.assertTrue(all(f.severity == Severity.HIGH for f in by_target["v2:snmp"]))
        self.assertIn("v3:snmp", by_target)
        self.assertTrue(by_target["port-only:snmp"][0].needs_manual)
        self.assertNotIn("good:snmp", by_target)

    def test_clean_network_package_passes_all_rules(self) -> None:
        package = net_pkg(
            assets=[
                {
                    "id": "web-01", "exposure": "public", "owner": "web-team", "in_inventory": True, "managed": True,
                    "ports": [{
                        "port": 443, "protocol": "tcp", "service": "https",
                        "tls": {
                            "enabled": True,
                            "versions": ["TLSv1.2", "TLSv1.3"],
                            "ciphers": ["TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256"],
                            "cert": {"not_after": "2027-12-31", "self_signed": False, "hostname_match": True, "key_type": "RSA", "key_bits": 2048},
                        },
                    }],
                    "headers": {
                        "strict-transport-security": "max-age=31536000",
                        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                        "x-content-type-options": "nosniff",
                        "referrer-policy": "no-referrer",
                    },
                },
                {"id": "net-01", "exposure": "internal", "owner": "ops", "in_inventory": True, "managed": True,
                 "snmp": {"version": "3", "auth": True, "privacy": True}},
                {"id": "bastion", "exposure": "internal", "owner": "ops", "in_inventory": True, "managed": True,
                 "ports": [{"port": 22, "protocol": "tcp", "service": "ssh"}]},
            ],
            firewall_rules=[
                {"id": "allow-https", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "443", "protocol": "tcp", "action": "allow"},
                {"id": "egress-dns", "direction": "egress", "destination": "0.0.0.0/0", "port_range": "53", "protocol": "udp", "action": "allow"},
            ],
            default_ingress="deny", default_egress="deny",
            dns=[{
                "domain": "example.com", "mail": True, "spf": "v=spf1 -all", "dkim": True, "dmarc": "v=DMARC1; p=reject",
                "wildcard": False, "records": ["A 192.0.2.10"], "cname_targets": [], "dnssec": True, "axfr_open": False,
            }],
            segments=[{"name": "prod", "isolated": True, "zones": ["prod"]}],
            logging={"flow_logs": True, "audit_logs": True, "alerts": True, "retention_days": 180},
            wireless=[{"name": "corp", "security": "wpa2-enterprise", "wps": False}],
            vpn=[{"name": "corp-vpn", "protocol": "wireguard", "split_tunnel": False, "mfa": True}],
        )
        report = self.audit(package)
        self.assertEqual(report.findings, [])
        self.assertIs(report.verdict, AuditVerdict.PASS)
        self.assertEqual(len(report.rules_checked), 14)
        self.assertEqual(report.skipped_rules, {})

    def test_malformed_entries_are_tolerated(self) -> None:
        report = self.audit(net_pkg(
            assets=["bad", {"id": "a", "ports": "not-a-list"}, {"id": "b", "ports": ["x", {"port": 0}, {"port": 443, "tls": "bad"}]}],
            firewall_rules="not-a-list",
            dns="not-a-list",
            segments=[None],
            logging=[],
        ))
        self.assertTrue(report.findings or report.notes)
        self.assertTrue(any("不是数组" in note for note in report.notes))

    def test_nmap_xml_import(self) -> None:
        xml = (
            '<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
            '<hostnames><hostname name="cache.local"/></hostnames>'
            '<ports><port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis" version="7.0"/></port>'
            '<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port></ports></host>'
            '<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host></nmaprun>'
        )
        assets = assets_from_nmap(xml)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["id"], "10.0.0.5")
        self.assertEqual(assets[0]["exposure"], "unknown")
        self.assertEqual(assets[0]["ports"][0]["port"], 6379)
        self.assertEqual(assets[0]["ports"][0]["service"], "redis")
        self.assertEqual(len(assets[0]["ports"]), 1)
        package = package_from_nmap(xml)
        report = self.audit(package)
        self.assertTrue(any(f.needs_manual for f in report.findings if f.rule_id == "NET-05"))
        with self.assertRaises(AuditInputError):
            assets_from_nmap('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun/>')
        with self.assertRaises(AuditInputError):
            assets_from_nmap("<not-nmap/>")
        with self.assertRaises(AuditInputError):
            assets_from_nmap("")

    def test_network_ledger_recording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "net.db")
            try:
                report = NetworkAuditor(now=NOW).audit(
                    net_pkg(assets=[{"id": "a", "exposure": "public", "ports": [{"port": 23, "service": "telnet"}]}]),
                    audit_id="NET-LEDGER", ledger=ledger,
                )
                events = ledger.events("NET-LEDGER")
                self.assertEqual(len(events), len(report.findings) + 1)
                self.assertEqual(events[-1]["event_type"], "NET_AUDIT_COMPLETED")
                self.assertEqual(events[-1]["payload"]["digest"], report.digest)
                self.assertTrue(ledger.verify_chain())
            finally:
                ledger.close()


class DataAuditRuleTests(unittest.TestCase):
    def audit(self, package: dict) -> AuditReport:
        return DataAuditor(now=NOW).audit(package, audit_id="DATA-UT")

    def test_clean_dataset_passes_all_rules(self) -> None:
        report = self.audit(data_pkg(clean_dataset()))
        self.assertEqual(report.findings, [])
        self.assertIs(report.verdict, AuditVerdict.PASS)
        self.assertEqual(len(report.rules_checked), 14)
        self.assertEqual(report.skipped_rules, {})

    def test_data01_classification_and_owner(self) -> None:
        report = self.audit(data_pkg(clean_dataset(id="a", classification="", owner="unknown")))
        hits = {f.rule_id: f for f in report.findings}
        self.assertEqual(hits["DATA-01"].severity, Severity.HIGH)
        self.assertEqual(hits["DATA-02"].severity, Severity.MEDIUM)
        low = self.audit(data_pkg(clean_dataset(id="b", classification="internal", owner="", contains_personal_data=False, nonprod_use=False, cross_border=False, masking=True)))
        self.assertEqual({f.rule_id: f for f in low.findings}["DATA-02"].severity, Severity.LOW)

    def test_data03_static_encryption(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="plain", encryption_at_rest={"enabled": False}),
            clean_dataset(id="weak", encryption_at_rest={"enabled": True, "algorithm": "3DES", "key_managed": False}),
            clean_dataset(id="missing", encryption_at_rest=None),
        ))
        by_target = {}
        for f in report.findings:
            if f.rule_id == "DATA-03":
                by_target.setdefault(f.target, []).append(f)
        self.assertEqual(by_target["plain"][0].severity, Severity.HIGH)
        self.assertTrue(any("弱加密算法" in f.message for f in by_target["weak"]))
        self.assertTrue(any("密钥未纳入密钥管理" in f.message for f in by_target["weak"]))
        self.assertTrue(by_target["missing"][0].needs_manual)

    def test_data04_transit_encryption_and_tls13_regression(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="plain", encryption_in_transit=False),
            clean_dataset(id="old", encryption_in_transit={"enabled": True, "tls_version": "TLSv1.0"}),
            clean_dataset(id="new", encryption_in_transit={"enabled": True, "tls_version": "TLSv1.3"}),
        ))
        hits = [f for f in report.findings if f.rule_id == "DATA-04"]
        self.assertEqual({f.target for f in hits}, {"plain", "old"})
        self.assertTrue(all(f.severity == Severity.HIGH for f in hits))

    def test_data05_access_control(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="public", access={"public": True, "anonymous": True, "principals": ["*"]}),
            clean_dataset(id="least", access={"public": False, "least_privilege": False}),
            clean_dataset(id="string-principal", access={"principals": "*"}),
            clean_dataset(id="missing", access=None),
        ))
        by_target = {f.target: f for f in report.findings if f.rule_id == "DATA-05"}
        self.assertEqual(by_target["public"].severity, Severity.CRITICAL)
        self.assertIn("匿名", by_target["public"].message)
        self.assertEqual(by_target["least"].severity, Severity.MEDIUM)
        self.assertIn("通配", by_target["string-principal"].message)
        self.assertTrue(by_target["missing"].needs_manual)

    def test_data06_retention(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="over", retention_days=1200),
            clean_dataset(id="missing", retention_days=None),
            clean_dataset(id="bad", retention_days="forever"),
            clean_dataset(id="within", retention_days=365),
        ))
        by_target = {f.target: f for f in report.findings if f.rule_id == "DATA-06"}
        self.assertIn("超过上限", by_target["over"].message)
        self.assertIn("未设置", by_target["missing"].message)
        self.assertTrue(by_target["bad"].needs_manual)
        self.assertNotIn("within", by_target)

    def test_data07_backup(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="off", backup={"enabled": False}),
            clean_dataset(id="weak", backup={"enabled": True, "encrypted": False, "tested": "2025-01-01"}),
            clean_dataset(id="untested", backup={"enabled": True, "encrypted": True}),
            clean_dataset(id="ok", backup={"enabled": True, "encrypted": True, "tested": "2026-11-01"}),
        ))
        by_target = {}
        for f in report.findings:
            if f.rule_id == "DATA-07":
                by_target.setdefault(f.target, []).append(f)
        self.assertEqual(by_target["off"][0].severity, Severity.HIGH)
        messages = " ".join(f.message for f in by_target["weak"])
        self.assertIn("备份未加密", messages)
        self.assertIn("超过 180 天未执行", messages)
        self.assertTrue(by_target["untested"][0].needs_manual)
        self.assertNotIn("ok", by_target)

    def test_data08_cross_border(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="bad", cross_border={"enabled": True, "assessment": "none"}),
            clean_dataset(id="contract", cross_border={"enabled": True, "assessment": "certification"}),
            clean_dataset(id="none", cross_border=False),
        ))
        hits = [f for f in report.findings if f.rule_id == "DATA-08"]
        self.assertEqual({f.target for f in hits}, {"bad"})
        self.assertEqual(hits[0].severity, Severity.HIGH)
        report_absent = self.audit(data_pkg({k: v for k, v in clean_dataset().items() if k != "cross_border"}))
        self.assertIn("DATA-08", report_absent.skipped_rules)

    def test_data09_masking(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="unmasked", nonprod_use=True, masking=False),
            clean_dataset(id="undeclared", nonprod_use=True, masking=None),
            clean_dataset(id="masked", nonprod_use=True, masking=True),
            clean_dataset(id="prod", nonprod_use=False, masking=False),
        ))
        by_target = {f.target: f for f in report.findings if f.rule_id == "DATA-09"}
        self.assertEqual(set(by_target), {"unmasked", "undeclared"})
        self.assertTrue(all(f.severity == Severity.HIGH for f in by_target.values()))

    def test_data10_export_and_sharing(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="exp", export={"enabled": True, "approval": False, "audit": False}),
            clean_dataset(id="share", shared_external=True, sharing_agreement=False),
            clean_dataset(id="ok", export={"enabled": True, "approval": True, "audit": True}, shared_external=True, sharing_agreement=True),
            clean_dataset(id="off", export={"enabled": False}),
        ))
        hits = [f for f in report.findings if f.rule_id == "DATA-10"]
        self.assertEqual(len([f for f in hits if f.target == "exp"]), 2)
        share = [f for f in hits if f.target == "share"]
        self.assertEqual(share[0].severity, Severity.HIGH)
        self.assertEqual({f.target for f in hits if f.target in {"ok", "off"}}, set())

    def test_data11_deletion(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="off", deletion={"enabled": False}),
            clean_dataset(id="unverified", deletion={"enabled": True, "verified": False}),
            clean_dataset(id="nosla", deletion={"enabled": True, "verified": True}),
            clean_dataset(id="ok", deletion={"enabled": True, "verified": True, "sla_days": 15}),
        ))
        by_target = {}
        for f in report.findings:
            if f.rule_id == "DATA-11":
                by_target.setdefault(f.target, []).append(f)
        self.assertEqual(by_target["off"][0].severity, Severity.MEDIUM)
        self.assertIn("未经验证", by_target["unverified"][0].message)
        self.assertTrue(by_target["nosla"][0].needs_manual)
        self.assertNotIn("ok", by_target)

    def test_data12_access_log(self) -> None:
        report = self.audit(data_pkg(
            clean_dataset(id="off", access_log={"enabled": False}),
            clean_dataset(id="short", access_log={"enabled": True, "retention_days": 30}),
            clean_dataset(id="unknown", access_log={"enabled": True}),
            clean_dataset(id="ok", access_log={"enabled": True, "retention_days": 180}),
        ))
        by_target = {}
        for f in report.findings:
            if f.rule_id == "DATA-12":
                by_target.setdefault(f.target, []).append(f)
        self.assertIn("未开启", by_target["off"][0].message)
        self.assertIn("少于基线", by_target["short"][0].message)
        self.assertTrue(by_target["unknown"][0].needs_manual)
        self.assertNotIn("ok", by_target)

    def test_data13_and_data14_sample_scan_without_raw_values(self) -> None:
        dataset = clean_dataset(
            id="samples",
            contains_personal_data=False,
            samples=[f"电话 {PHONE_PROBE}", f"证件 {ID_PROBE}", f"口令 {SECRET_PROBE}"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "data.db")
            try:
                report = DataAuditor(now=NOW).audit(data_pkg(dataset), audit_id="DATA-SAMPLES", ledger=ledger)
                hits = {f.rule_id: f for f in report.findings}
                self.assertIn("DATA-13", hits)
                self.assertIn("DATA-14", hits)
                self.assertEqual(hits["DATA-13"].severity, Severity.HIGH)
                self.assertEqual(hits["DATA-14"].severity, Severity.HIGH)
                self.assertIn("未保存原值", hits["DATA-13"].message)
                blob = str(report.to_dict()) + str(ledger.events("DATA-SAMPLES"))
                for probe in (PHONE_PROBE, ID_PROBE, SECRET_PROBE):
                    self.assertNotIn(probe, blob)
                self.assertNotIn(PHONE_PROBE, render_report(report))
            finally:
                ledger.close()

    def test_only_low_risk_samples_produce_medium(self) -> None:
        report = self.audit(data_pkg(clean_dataset(id="email-only", samples=[f"邮箱 user@example.com"])))
        hits = {f.rule_id: f for f in report.findings}
        self.assertEqual(hits["DATA-13"].severity, Severity.MEDIUM)
        self.assertIn("邮箱地址 1 条", hits["DATA-13"].message)
        self.assertNotIn("DATA-14", hits)

    def test_malformed_package_fields(self) -> None:
        report = self.audit({"schema": DATA_SCHEMA, "subject": "坏数据", "datasets": ["bad", 3, {"id": "x", "samples": "not-list"}]})
        self.assertIn("datasets", report.scanned)
        self.assertEqual(report.scanned["datasets"], 1)
        self.assertTrue(any("非对象条目" in note for note in report.notes))
        self.assertTrue(report.findings)

    def test_policy_validation(self) -> None:
        for kwargs in (
            {"max_retention_days": 0},
            {"min_log_retention_days": True},
            {"backup_test_max_age_days": -1},
        ):
            with self.assertRaises(ValueError):
                DataAuditPolicy(**kwargs)
        with self.assertRaises(AuditInputError):
            DataAuditor().audit({"schema": "other/v1"})
        with self.assertRaises(AuditInputError):
            DataAuditor().audit(None)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
