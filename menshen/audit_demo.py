"""门神技术审计演示：网络安全 / 数据安全 / 代码安全 / 日志安全一体的可运行样例。

运行：python -m menshen.audit_demo
产出：
    out/audit/audit.db                     同一哈希链台账（NET_/DATA_/CODE_/LOG_ 审计事件）
    out/audit/reports/<audit_id>.md|json   各审计报告（固定 6 节，动态文本已转义）
说明：代码审计 fixture 在临时目录内生成并在审计后销毁，不把含缺陷/凭据示例的源码落盘到仓库；
      所有探针（样本手机号/证件号/凭据）均在运行时拼装，演示脚本源码不含可识别字面量。
"""
from __future__ import annotations

import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from menshen.audit import AuditVerdict, write_json, write_report
from menshen.codeaudit import CodeAuditor
from menshen.dataaudit import DataAuditor
from menshen.ledger import Ledger
from menshen.logaudit import LogAuditor
from menshen.netaudit import NetworkAuditor, package_from_nmap

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out" / "audit"
REPORTS = OUT / "reports"
DB_PATH = OUT / "audit.db"

# 演示用合成探针：运行时拼装，源码不含可识别字面量
_ID_PROBE = "".join(["110101", "19900307", "4567"])
_PHONE_PROBE = "".join(["138", "1234", "5678"])
_SECRET_PROBE = "Zx9" + "Qw8" + "Er7" + "Ty6"
_NOW = datetime(2026, 12, 30, 10, 0, 0)
_TODAY = "2026-12-30"


def reset_out() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    REPORTS.mkdir(parents=True, exist_ok=True)


def banner(title: str) -> None:
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def emit(report, label: str, ledger: Ledger) -> None:
    md_path = write_report(report, REPORTS)
    write_json(report, REPORTS)
    counts = report.counts
    print(
        f"[{label}] 编号 {report.audit_id} | 结论 {report.verdict.value}（{report.verdict.label}）| "
        f"发现 {counts['total']} 项（critical {counts['critical']} / high {counts['high']} / "
        f"medium {counts['medium']} / low {counts['low']}）| 待核实 {report.pending_verification}"
    )
    print(f"  规则覆盖：已执行 {len(report.rules_checked)} 条；未执行 {len(report.skipped_rules)} 条")
    for finding in report.findings[:5]:
        manual = " [待核实]" if finding.needs_manual else ""
        print(f"  - {finding.rule_id} {finding.severity.value:<8} {finding.target}：{finding.message[:70]}{manual}")
    if len(report.findings) > 5:
        print(f"  … 其余 {len(report.findings) - 5} 项见报告 {md_path.name}")
    print(f"  报告：{md_path}")


def build_network_package() -> dict:
    return {
        "schema": "menshen.network_audit/v1",
        "subject": "示例生产网络（合成证据包）",
        "assets": [
            {
                "id": "web-01",
                "name": "官网前端",
                "kind": "host",
                "exposure": "public",
                "owner": "web-team",
                "in_inventory": True,
                "ports": [
                    {"port": 21, "protocol": "tcp", "service": "ftp"},
                    {"port": 80, "protocol": "tcp", "service": "http"},
                ],
            },
            {
                "id": "api-01",
                "name": "开放 API",
                "kind": "host",
                "exposure": "public",
                "owner": "api-team",
                "in_inventory": True,
                "ports": [
                    {
                        "port": 443,
                        "protocol": "tcp",
                        "service": "https",
                        "tls": {
                            "enabled": True,
                            "versions": ["TLSv1.0", "TLSv1.1", "TLSv1.2"],
                            "ciphers": ["RC4-SHA", "ECDHE-RSA-AES128-GCM-SHA256"],
                            "cert": {
                                "not_after": "2026-01-01",
                                "self_signed": True,
                                "hostname_match": False,
                                "key_type": "RSA",
                                "key_bits": 1024,
                            },
                        },
                    },
                    {"port": 8443, "protocol": "tcp", "service": "https"},
                ],
            },
            {
                "id": "db-01",
                "name": "业务数据库",
                "kind": "database",
                "exposure": "public",
                "owner": "dba-team",
                "in_inventory": True,
                "ports": [{"port": 3306, "protocol": "tcp", "service": "mysql"}],
            },
            {
                "id": "edge-01",
                "name": "堡垒机",
                "kind": "host",
                "exposure": "public",
                "owner": "ops-team",
                "in_inventory": True,
                "ports": [{"port": 22, "protocol": "tcp", "service": "ssh"}],
            },
            {
                "id": "web-02",
                "name": "活动页",
                "kind": "host",
                "exposure": "public",
                "owner": "marketing",
                "headers": {
                    "content-security-policy": "default-src 'self'",
                    "set-cookie": "session=demo; Path=/",
                },
            },
            {
                "id": "net-01",
                "name": "网络设备",
                "kind": "switch",
                "exposure": "internal",
                "snmp": {"version": "2c", "community": "public", "auth": False, "privacy": False},
                "ports": [{"port": 161, "protocol": "udp", "service": "snmp"}],
            },
            {
                "id": "shadow-01",
                "name": "未登记主机",
                "kind": "host",
                "exposure": "internal",
                "in_inventory": False,
                "managed": False,
                "ports": [{"port": 8080, "protocol": "tcp", "service": "http-alt"}],
            },
        ],
        "firewall_rules": [
            {"id": "sg-wide", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "0-65535", "protocol": "tcp", "action": "allow"},
            {"id": "sg-ssh", "direction": "ingress", "source": "0.0.0.0/0", "port_range": "22", "protocol": "tcp", "action": "allow"},
            {"id": "sg-egress", "direction": "egress", "destination": "0.0.0.0/0", "port_range": "all", "protocol": "all", "action": "allow"},
        ],
        "default_ingress": "allow",
        "dns": [
            {
                "domain": "example.com",
                "mail": True,
                "spf": "v=spf1 include:_spf.example.com -all",
                "dkim": False,
                "dmarc": "v=DMARC1; p=none",
                "wildcard": True,
                "cname_targets": [{"target": "old-cdn.example.net", "dangling": True}],
                "dnssec": False,
                "axfr_open": True,
            }
        ],
        "segments": [
            {"name": "flat-lan", "isolated": False, "flat_network": True, "zones": ["prod", "office", "public"]},
        ],
        "logging": {"flow_logs": False, "audit_logs": False, "alerts": False, "retention_days": 30},
        "wireless": [
            {"name": "guest-wifi", "security": "open", "wps": True},
            {"name": "office-wifi", "security": "wpa-tkip"},
        ],
        "vpn": [{"name": "branch-vpn", "protocol": "pptp", "split_tunnel": True, "mfa": False}],
    }


def build_data_packages() -> tuple[dict, dict]:
    clean = {
        "schema": "menshen.data_audit/v1",
        "subject": "用户主数据（合规样例）",
        "datasets": [
            {
                "id": "user_profile",
                "owner": "user-data-team",
                "classification": "confidential",
                "contains_personal_data": True,
                "retention_days": 365,
                "encryption_at_rest": {"enabled": True, "algorithm": "AES-256", "key_managed": True},
                "encryption_in_transit": {"enabled": True, "tls_version": "TLSv1.3"},
                "access": {
                    "public": False,
                    "anonymous": False,
                    "wildcard": False,
                    "principals": ["role:analyst", "role:auditor"],
                    "least_privilege": True,
                },
                "backup": {"enabled": True, "encrypted": True, "tested": "2026-11-01"},
                "cross_border": {"enabled": True, "assessment": "standard_contract"},
                "nonprod_use": True,
                "masking": True,
                "export": {"enabled": True, "approval": True, "audit": True},
                "shared_external": False,
                "deletion": {"enabled": True, "verified": True, "sla_days": 30},
                "access_log": {"enabled": True, "retention_days": 180},
            }
        ],
    }
    risky = {
        "schema": "menshen.data_audit/v1",
        "subject": "营销数据（风险样例）",
        "datasets": [
            {
                "id": "ds_marketing",
                "owner": "",
                "classification": "",
                "contains_personal_data": False,
                "retention_days": 1200,
                "encryption_at_rest": {"enabled": False},
                "encryption_in_transit": {"enabled": True, "tls_version": "TLSv1.1"},
                "access": {"public": True, "anonymous": True, "principals": ["*"], "least_privilege": False},
                "backup": {"enabled": True, "encrypted": False, "tested": "2025-01-01"},
                "cross_border": {"enabled": True, "assessment": "none"},
                "nonprod_use": True,
                "export": {"enabled": True, "approval": False, "audit": False},
                "shared_external": True,
                "sharing_agreement": False,
                "deletion": {"enabled": True, "verified": False},
                "access_log": {"enabled": True, "retention_days": 30},
                "samples": [
                    f"联系人电话 {_PHONE_PROBE}",
                    f"证件号码 {_ID_PROBE}",
                    f"配置片段 password={_SECRET_PROBE}",
                ],
            }
        ],
    }
    return clean, risky


def build_code_fixture(root: Path) -> None:
    (root / "app.py").write_text(
        "\n".join(
            [
                "import hashlib",
                "import pickle",
                "import random",
                "import subprocess",
                "import tarfile",
                "import tempfile",
                "import yaml",
                "from flask import render_template_string",
                "import requests",
                "",
                "API_" + "TOKEN = '" + _SECRET_PROBE + "'",
                "",
                "def run(cmd):",
                "    return subprocess.run(cmd, shell=True)",
                "",
                "def bad_sql(cursor, user_id):",
                "    cursor.execute(f'SELECT * FROM users WHERE id={user_id}')",
                "",
                "def load(data):",
                "    return pickle.loads(data), yaml.load(data)",
                "",
                "def digest(value):",
                "    return hashlib.md5(value).hexdigest()",
                "",
                "def fetch(url):",
                "    return requests.get(url, verify=False)",
                "",
                "def extract(path, dst):",
                "    with tarfile.open(path) as archive:",
                "        archive.extractall(dst)",
                "    return tempfile.mktemp()",
                "",
                "def page(name):",
                "    return render_template_string(name)",
                "",
                "def make_session_token():",
                "    token = random.random()",
                "    return token",
                "",
                "def show(user):",
                "    print(user.password)",
                "",
                "def swallow(value):",
                "    try:",
                "        return int(value)",
                "    except ValueError:",
                "        pass",
                "",
                "def dynamic(name):",
                "    return __import__(name)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "web.js").write_text(
        "\n".join(
            [
                "const cp = require('child_process');",
                "function runCommand(input) {",
                "    cp.exec(input);",
                "}",
                "function insecureFetch(url) {",
                "    return fetch(url, { rejectUnauthorized: false });",
                "}",
                "function render(el, data) {",
                "    el.innerHTML = data;",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / ".env").write_text(f"DEBUG=true\nAPP_SECRET={_SECRET_PROBE}\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests>=2.0\nflask==3.0.0\n", encoding="utf-8")


def build_log_packages() -> tuple[dict, dict]:
    clean_sources = []
    for stype in ("auth", "audit", "security", "network", "db", "app", "cloud"):
        clean_sources.append(
            {
                "name": f"{stype}-log",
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
        )
    clean = {
        "schema": "menshen.log_audit/v1",
        "subject": "示例日志平台（合成合规样例）",
        "environment": "production",
        "retention_days": 180,
        "sources": clean_sources,
        "samples": [
            {"timestamp": "2026-12-30T10:00:00+08:00", "actor": "u:alice", "action": "login", "result": "success"},
            {"timestamp": "2026-12-30T10:01:00+08:00", "actor": "u:alice", "action": "query_log", "result": "allow"},
        ],
        "alerts": [{"name": "failed-login-burst", "enabled": True, "rule": "failed_login > 5 within 5m"}],
        "log_management_audited": True,
    }
    risky = {
        "schema": "menshen.log_audit/v1",
        "subject": "示例日志平台（合成风险样例）",
        "environment": "production",
        "sources": [
            {
                "name": "auth-log",
                "type": "auth",
                "enabled": False,
                "retention_days": 10,
                "integrity": "none",
                "forwarded_to": "siem.internal:514",
                "transport": {"protocol": "udp", "tls": False},
                "encryption": False,
                "access": {"public": True, "principals": ["*"], "least_privilege": False},
                "time_sync": False,
                "level": "debug",
            }
        ],
        "samples": [
            "login failed user=alice token=" + _SECRET_PROBE,
            "login user=bob\r\n2026-12-30 admin action=grant result=success",
            {"timestamp": "2026-12-30T10:00:00+08:00", "action": "login"},
            {"timestamp": "2026-12-30T10:02:00+08:00", "actor": "u:ops", "action": "clear_logs", "result": "success"},
        ],
        "alerts": [{"name": "failed-login-burst", "enabled": False}],
        "log_management_audited": False,
    }
    return clean, risky


def main() -> int:
    reset_out()
    ledger = Ledger(DB_PATH)
    try:
        banner("1 / 5 · 网络安全审计（NET-01 ~ NET-14）")
        net_report = NetworkAuditor(now=lambda: _NOW).audit(
            build_network_package(),
            audit_id="NET-DEMO-20261230",
            ledger=ledger,
        )
        emit(net_report, "NET", ledger)
        assert net_report.verdict is AuditVerdict.FAIL
        assert len(net_report.rules_checked) == 14, f"期望 14 条网络规则全部执行，实际 {len(net_report.rules_checked)}"

        banner("2 / 5 · Nmap XML 导入（暴露面未知的待核实标记）")
        nmap_xml = (
            '<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>'
            '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>'
        )
        nmap_report = NetworkAuditor(now=lambda: _NOW).audit(
            package_from_nmap(nmap_xml, subject="内网扫描导入"),
            audit_id="NET-NMAP-DEMO-20261230",
            ledger=ledger,
        )
        emit(nmap_report, "NMAP", ledger)
        assert any(f.needs_manual for f in nmap_report.findings), "Nmap 导入应产生待核实条目"

        banner("3 / 5 · 数据安全审计（DATA-01 ~ DATA-14）")
        clean_pkg, risky_pkg = build_data_packages()
        clean_report = DataAuditor(now=lambda: _NOW).audit(clean_pkg, audit_id="DATA-CLEAN-DEMO-20261230", ledger=ledger)
        emit(clean_report, "DATA-CLEAN", ledger)
        assert clean_report.verdict is AuditVerdict.PASS, f"合规样例应为 PASS，实际 {clean_report.verdict}"
        risky_report = DataAuditor(now=lambda: _NOW).audit(risky_pkg, audit_id="DATA-DEMO-20261230", ledger=ledger)
        emit(risky_report, "DATA", ledger)
        assert len(risky_report.rules_checked) == 14, f"期望 14 条数据规则全部执行，实际 {len(risky_report.rules_checked)}"

        banner("4 / 5 · 代码安全审计（CODE-01 ~ CODE-14，临时目录 fixture）")
        with tempfile.TemporaryDirectory(prefix="menshen_code_") as tmp:
            fixture = Path(tmp)
            build_code_fixture(fixture)
            code_report = CodeAuditor().audit(fixture, subject="示例代码库（合成缺陷）", audit_id="CODE-DEMO-20261230", ledger=ledger)
        emit(code_report, "CODE", ledger)
        assert len(code_report.rules_checked) == 14, f"期望 14 条代码规则全部执行，实际 {len(code_report.rules_checked)}"
        assert _SECRET_PROBE not in str(code_report.to_dict()), "代码审计结果不应包含凭据原值"

        banner("5 / 5 · 日志安全审计（LOG-01 ~ LOG-14）")
        clean_logs, risky_logs = build_log_packages()
        log_clean = LogAuditor(now=lambda: _NOW).audit(
            clean_logs, audit_id="LOG-CLEAN-DEMO-20261230", ledger=ledger
        )
        emit(log_clean, "LOG-CLEAN", ledger)
        assert log_clean.verdict is AuditVerdict.PASS, f"合规日志样例应为 PASS，实际 {log_clean.verdict}"
        assert len(log_clean.rules_checked) == 14, f"期望 14 条日志规则全部执行，实际 {len(log_clean.rules_checked)}"
        log_report = LogAuditor(now=lambda: _NOW).audit(risky_logs, audit_id="LOG-DEMO-20261230", ledger=ledger)
        emit(log_report, "LOG", ledger)
        assert log_report.verdict is AuditVerdict.FAIL, f"风险日志样例应为 FAIL，实际 {log_report.verdict}"
        assert len(log_report.rules_checked) == 14, f"期望 14 条日志规则全部执行，实际 {len(log_report.rules_checked)}"
        assert _SECRET_PROBE not in str(log_report.to_dict()), "日志审计结果不应包含凭据原值"

        banner("台账校验")
        checked = ledger.verify_all()
        events = ledger.events()
        print(f"台账：{DB_PATH}")
        print(f"事件总数：{len(events)}；哈希链：{'通过' if checked['chain_ok'] else '失败'}；快照：{checked['snapshots_ok']}")
        print(f"链头：{ledger.chain_head()[:16]}…")
        print(f"报告目录：{REPORTS}")
        assert checked["chain_ok"] and checked["snapshots_ok"], "台账校验失败"
        print("\n全部审计演示完成：4 个审计域 + Nmap 导入，56 条规则覆盖。")
    finally:
        ledger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
