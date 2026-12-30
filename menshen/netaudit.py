"""网络安全审计：对网络资产与配置证据做确定性检查（netaudit.py）。

输入是“网络审计包”（JSON 对象，或 Nmap XML 导入的资产清单），不主动扫描网络、
不执行目标代码。检查 14 条规则（NET-01 ~ NET-14），输出带证据引用的发现清单：

    NET-01 明文/废弃协议暴露              NET-08 DNS 配置风险（通配符/悬空 CNAME/DNSSEC/AXFR）
    NET-02 传输层未启用 TLS               NET-09 网络分段不足（生产与办公/公网混布）
    NET-03 TLS 版本过旧或弱套件           NET-10 资产清单缺失（影子资产/未纳管/无归属）
    NET-04 证书风险（过期/临期/自签等）   NET-11 无线与 VPN 弱配置
    NET-05 管理端口/数据服务公网暴露      NET-12 日志监测与留存不足
    NET-06 防火墙/安全组规则过宽          NET-13 HTTP 安全响应头/Cookie 属性缺失
    NET-07 邮件认证缺失（SPF/DKIM/DMARC） NET-14 SNMP 弱配置（v1/v2c/默认团体字）

约定：
- 资产 ``exposure`` 为 public / internal / restricted / 未提供（unknown）。
  未提供时按保守口径保留基础严重度并标记「待核实」（needs_manual=True）。
- 发现只写资产编号、端口、规则编号与说明，不写配置原文/凭据。
- Nmap XML 仅提供端口与服务，``exposure`` 记为 unknown，暴露面相关条目自动标待核实。

CLI：
    python -m menshen.netaudit --package net.json [--ledger out/audit/audit.db] [--out out/audit] [--json]
    python -m menshen.netaudit --package scan.xml  [--subject 生产环境]
退出码：0=通过/需关注（WARN），1=不通过（FAIL），2=输入错误。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .audit import (
    AuditDomain,
    AuditFinding,
    AuditInputError,
    AuditReport,
    finalize_report,
    new_audit_id,
    cli_exit_code,
    record_report,
    render_report,
    write_json,
    write_report,
)
from .models import Severity

SCHEMA = "menshen.network_audit/v1"
MAX_PACKAGE_BYTES = 8 * 1024 * 1024
MIN_LOG_RETENTION_DAYS = 180
_LABEL_LIMIT = 120


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    title: str
    remediation: str
    cwe: str = ""


def _spec(rule_id: str, category: str, title: str, remediation: str, cwe: str = "") -> RuleSpec:
    return RuleSpec(rule_id, category, title, remediation, cwe)


NETWORK_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "NET-01",
        "plaintext_protocol",
        "明文/废弃协议暴露",
        "下线 Telnet/FTP/TFTP/RSH 等明文协议，Web 与 LDAP 改用 TLS，SMB 仅限受控网段。",
        "CWE-319",
    ),
    _spec(
        "NET-02",
        "transport_encryption",
        "传输层未启用 TLS",
        "为对外服务启用 TLS 1.2+ 并禁用明文回退；补充缺失的 TLS 配置证据。",
        "CWE-319",
    ),
    _spec(
        "NET-03",
        "tls_config",
        "TLS 版本过旧或弱套件",
        "禁用 SSLv2/SSLv3/TLS1.0/TLS1.1，仅保留 TLS1.2/1.3 与 AEAD 套件（剔除 RC4/3DES/DES/NULL/EXPORT/MD5）。",
        "CWE-327",
    ),
    _spec(
        "NET-04",
        "certificate",
        "证书配置风险",
        "更换过期或临期证书，使用受信 CA 签发且主机名匹配的证书，密钥长度 RSA≥2048 或 ECDSA≥256。",
        "CWE-295",
    ),
    _spec(
        "NET-05",
        "exposed_service",
        "管理端口/数据服务公网暴露",
        "管理端口（SSH/RDP/VNC/WinRM）与数据服务（数据库/缓存/搜索/消息队列）禁止对公网开放，改经堡垒机或内网访问。",
        "CWE-284",
    ),
    _spec(
        "NET-06",
        "firewall",
        "防火墙/安全组规则过宽",
        "收敛 0.0.0.0/0 入站规则，禁止任意来源访问管理/数据端口与全端口放行，默认入站拒绝。",
        "CWE-284",
    ),
    _spec(
        "NET-07",
        "email_auth",
        "邮件认证缺失（SPF/DKIM/DMARC）",
        "为邮件域配置 SPF、DKIM 与 DMARC，DMARC 策略至少推进到 quarantine 或 reject。",
        "CWE-290",
    ),
    _spec(
        "NET-08",
        "dns",
        "DNS 配置风险",
        "清理通配符记录与悬空 CNAME（防子域接管），启用 DNSSEC，禁止 AXFR 对外公开。",
        "CWE-350",
    ),
    _spec(
        "NET-09",
        "segmentation",
        "网络分段不足",
        "生产区与办公/测试/公网区隔离，启用网段隔离策略并限制跨区访问。",
        "CWE-923",
    ),
    _spec(
        "NET-10",
        "asset_inventory",
        "资产清单缺失或未纳管",
        "补齐资产归属与台账登记，未登记资产先隔离核查再纳管。",
        "CWE-1059",
    ),
    _spec(
        "NET-11",
        "wireless_vpn",
        "无线与 VPN 弱配置",
        "无线禁用开放/WEP/WPA-TKIP/WPS，改用 WPA2-Enterprise 或 WPA3；VPN 禁用 PPTP/L2TP-PSK 并关闭拆分隧道。",
        "CWE-327",
    ),
    _spec(
        "NET-12",
        "logging",
        "日志监测与留存不足",
        "开启流量日志、审计日志与告警，日志留存不少于 180 天并接入集中监测。",
        "CWE-778",
    ),
    _spec(
        "NET-13",
        "http_headers",
        "HTTP 安全响应头或 Cookie 属性缺失",
        "补齐 HSTS、CSP、X-Content-Type-Options、X-Frame-Options、Referrer-Policy；Cookie 启用 Secure/HttpOnly。",
        "CWE-693",
    ),
    _spec(
        "NET-14",
        "snmp",
        "SNMP 弱配置",
        "停用 SNMP v1/v2c，升级到 SNMPv3（authPriv），更换默认团体字并限制访问来源。",
        "CWE-521",
    ),
)
RULE_MAP: dict[str, RuleSpec] = {spec.rule_id: spec for spec in NETWORK_RULES}

_PLAINTEXT_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("FTP", Severity.HIGH),
    23: ("Telnet", Severity.HIGH),
    25: ("SMTP", Severity.MEDIUM),
    69: ("TFTP", Severity.HIGH),
    80: ("HTTP", Severity.MEDIUM),
    110: ("POP3", Severity.MEDIUM),
    143: ("IMAP", Severity.MEDIUM),
    389: ("LDAP", Severity.MEDIUM),
    445: ("SMB", Severity.HIGH),
    514: ("RSH", Severity.HIGH),
}
_PLAINTEXT_SERVICES: dict[str, tuple[str, Severity]] = {
    "ftp": ("FTP", Severity.HIGH),
    "telnet": ("Telnet", Severity.HIGH),
    "tftp": ("TFTP", Severity.HIGH),
    "http": ("HTTP", Severity.MEDIUM),
    "http-alt": ("HTTP", Severity.MEDIUM),
    "http-proxy": ("HTTP", Severity.MEDIUM),
    "smtp": ("SMTP", Severity.MEDIUM),
    "pop3": ("POP3", Severity.MEDIUM),
    "imap": ("IMAP", Severity.MEDIUM),
    "ldap": ("LDAP", Severity.MEDIUM),
    "microsoft-ds": ("SMB", Severity.HIGH),
    "netbios-ssn": ("NetBIOS", Severity.HIGH),
    "rsh": ("RSH", Severity.HIGH),
    "shell": ("rsh", Severity.HIGH),
}
_MANAGEMENT_PORTS: dict[int, str] = {22: "SSH", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM-TLS"}
_DATA_PORTS: dict[int, str] = {
    1433: "MSSQL",
    1521: "Oracle",
    2181: "ZooKeeper",
    2375: "Docker API",
    2376: "Docker TLS",
    3306: "MySQL",
    4369: "EPMD",
    5432: "PostgreSQL",
    5672: "AMQP",
    6379: "Redis",
    8500: "Consul",
    9042: "Cassandra",
    9200: "Elasticsearch",
    9300: "Elasticsearch Transport",
    11211: "Memcached",
    15672: "RabbitMQ 管理",
    27017: "MongoDB",
}
_TLS_PORTS = frozenset({443, 6443, 8443, 9443})
_TLS_SERVICE_HINTS = ("https", "ssl", "tls", "imaps", "pop3s", "smtps", "ldaps")
_WEAK_VERSION_RE = re.compile(r"(?i)(?<![a-z0-9])(?:sslv?[23]|tlsv?1(?:[._][01](?![0-9])|(?![._0-9])))(?![a-z0-9])")
_WEAK_CIPHER_HIGH_RE = re.compile(r"(?i)(?:^|[-_])(rc4|rc2|null|export|anon|anonymous)(?:[-_]|$)")
_WEAK_CIPHER_MED_RE = re.compile(r"(?i)(?:^|[-_])(3des|des|md5|sha1)(?:[-_]|$)")
_ANY_SOURCE = frozenset({"0.0.0.0/0", "::/0", "*", "any", "0.0.0.0", "::"})
_WEAK_COMMUNITIES = frozenset({"public", "private", "community", "ro", "rw", "snmp", "default"})
_EXPOSURE_LABEL = {"public": "public（公网）", "internal": "internal（内网）", "restricted": "restricted（受限）", "unknown": "unknown（未提供，待核实）"}
_DOWNGRADE = {Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW, Severity.LOW: Severity.LOW}


def _clean(value: Any, limit: int = _LABEL_LIMIT) -> str:
    if value is None:
        return ""
    text = re.sub(r"\s+", " ", str(value)).strip()
    return text[:limit]


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


@dataclass
class _Asset:
    asset_id: str
    raw: Mapping[str, Any]
    ports: list[dict[str, Any]]


@dataclass
class _Ctx:
    today: date
    findings: list[AuditFinding] = field(default_factory=list)
    rules_checked: set[str] = field(default_factory=set)
    skipped: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    scanned: dict[str, Any] = field(default_factory=dict)
    assets: list[_Asset] = field(default_factory=list)

    def add(
        self,
        rule_id: str,
        target: str,
        message: str,
        *,
        severity: Severity | None = None,
        needs_manual: bool = False,
        evidence_ref: str = "",
        cwe: str | None = None,
    ) -> None:
        spec = RULE_MAP[rule_id]
        self.findings.append(
            AuditFinding(
                rule_id=rule_id,
                domain=AuditDomain.NETWORK,
                category=spec.category,
                title=spec.title,
                severity=severity or Severity.MEDIUM,
                target=_clean(target, 160),
                message=_clean(message, 400),
                remediation=spec.remediation,
                cwe=cwe if cwe is not None else spec.cwe,
                evidence_ref=_clean(evidence_ref, 160),
                needs_manual=needs_manual,
            )
        )
        self.rules_checked.add(rule_id)

    def mark(self, rule_id: str) -> None:
        self.rules_checked.add(rule_id)

    def skip(self, rule_id: str, reason: str) -> None:
        if rule_id not in self.rules_checked:
            self.skipped.setdefault(rule_id, _clean(reason, 160))

    def note(self, text: str) -> None:
        cleaned = _clean(text, 240)
        if cleaned and cleaned not in self.notes:
            self.notes.append(cleaned)


def _exposure(raw: Mapping[str, Any]) -> str:
    value = _clean(raw.get("exposure")).lower()
    if value in {"public", "internet", "external"}:
        return "public"
    if value in {"internal", "private", "intranet"}:
        return "internal"
    if value in {"restricted", "isolated"}:
        return "restricted"
    return "unknown"


def _exposure_adjust(base: Severity, exposure: str) -> tuple[Severity, bool]:
    """返回（严重度, 是否待核实）：未知暴露面按基础严重度并标待核实。"""
    if exposure == "public":
        return base, False
    if exposure in {"internal", "restricted"}:
        return _DOWNGRADE[base], False
    return base, True


def _normalize_ports(raw: Mapping[str, Any], asset_id: str, ctx: _Ctx) -> list[dict[str, Any]]:
    raw_ports = raw.get("ports")
    if raw_ports is None:
        return []
    if not isinstance(raw_ports, list):
        ctx.note(f"资产 {asset_id} 的 ports 字段不是数组，已跳过")
        return []
    ports: list[dict[str, Any]] = []
    invalid = 0
    for item in raw_ports:
        if isinstance(item, bool):
            invalid += 1
            continue
        if isinstance(item, (int, str)):
            item = {"port": item}
        if not isinstance(item, Mapping):
            invalid += 1
            continue
        port = _as_int(item.get("port"))
        if port is None or not (1 <= port <= 65535):
            invalid += 1
            continue
        entry = dict(item)
        entry["port"] = port
        entry["protocol"] = _clean(item.get("protocol") or "tcp").lower()[:12]
        entry["service"] = _clean(item.get("service")).lower()[:40]
        ports.append(entry)
    if invalid:
        ctx.note(f"资产 {asset_id} 有 {invalid} 条无效端口条目，已跳过")
    return ports


def _load_assets(package: Mapping[str, Any], ctx: _Ctx) -> None:
    raw_assets = package.get("assets")
    if raw_assets is None:
        return
    if not isinstance(raw_assets, list):
        ctx.note("assets 字段不是数组，已跳过资产相关检查")
        return
    ignored = 0
    for idx, raw in enumerate(raw_assets):
        if not isinstance(raw, Mapping):
            ignored += 1
            continue
        asset_id = _clean(raw.get("id") or raw.get("name") or f"asset#{idx + 1}", 80) or f"asset#{idx + 1}"
        ctx.assets.append(_Asset(asset_id, raw, _normalize_ports(raw, asset_id, ctx)))
    if ignored:
        ctx.note(f"assets 中有 {ignored} 条非对象条目，已跳过")
    ctx.scanned["assets"] = len(ctx.assets)
    ctx.scanned["ports"] = sum(len(asset.ports) for asset in ctx.assets)


def _tls_of(port: dict[str, Any], asset_id: str, ctx: _Ctx) -> tuple[dict[str, Any], bool]:
    if "tls" not in port:
        return {}, False
    value = port.get("tls")
    if isinstance(value, bool):
        return {"enabled": value}, True
    if isinstance(value, Mapping):
        return dict(value), True
    ctx.note(f"资产 {asset_id} 端口 {port['port']} 的 tls 字段格式无法识别，已跳过")
    return {}, False


def _is_tls_port(port: dict[str, Any]) -> bool:
    if port["port"] in _TLS_PORTS:
        return True
    service = port.get("service", "")
    return any(hint in service for hint in _TLS_SERVICE_HINTS)


def _check_plaintext(ctx: _Ctx) -> None:
    saw = any(asset.ports for asset in ctx.assets)
    for asset in ctx.assets:
        exposure = _exposure(asset.raw)
        for port in asset.ports:
            tls, tls_present = _tls_of(port, asset.asset_id, ctx)
            if tls_present and tls.get("enabled") is True:
                continue
            info = _PLAINTEXT_PORTS.get(port["port"]) or _PLAINTEXT_SERVICES.get(port.get("service", ""))
            if not info:
                continue
            name, base = info
            severity, manual = _exposure_adjust(base, exposure)
            ctx.add(
                "NET-01",
                f"{asset.asset_id}:{port['port']}/{port['protocol']}",
                f"{name}({port['port']}/{port['protocol']}) 使用明文或已废弃协议，暴露范围：{_EXPOSURE_LABEL[exposure]}",
                severity=severity,
                needs_manual=manual,
                evidence_ref=f"assets[{asset.asset_id}].ports[{port['port']}]",
            )
    if saw:
        ctx.mark("NET-01")
    else:
        ctx.skip("NET-01", "未提供端口证据")


def _check_tls_enabled(ctx: _Ctx) -> None:
    saw = False
    for asset in ctx.assets:
        exposure = _exposure(asset.raw)
        for port in asset.ports:
            if not _is_tls_port(port):
                continue
            saw = True
            tls, tls_present = _tls_of(port, asset.asset_id, ctx)
            target = f"{asset.asset_id}:{port['port']}/{port['protocol']}"
            if not tls_present:
                ctx.add(
                    "NET-02",
                    target,
                    f"TLS 服务端口 {port['port']} 未提供 TLS 配置证据，是否启用 TLS 待核实",
                    severity=Severity.MEDIUM,
                    needs_manual=True,
                    evidence_ref=f"assets[{asset.asset_id}].ports[{port['port']}]",
                )
                continue
            if tls.get("enabled") is False:
                severity, manual = _exposure_adjust(Severity.HIGH, exposure)
                ctx.add(
                    "NET-02",
                    target,
                    f"TLS 未启用（tls.enabled=false），以明文提供服务，暴露范围：{_EXPOSURE_LABEL[exposure]}",
                    severity=severity,
                    needs_manual=manual,
                    evidence_ref=f"assets[{asset.asset_id}].ports[{port['port']}].tls",
                )
    if saw:
        ctx.mark("NET-02")
    else:
        ctx.skip("NET-02", "未提供 TLS 服务端口（443/8443/9443 或 https/ssl 服务）证据")


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None and str(item).strip()]
    return []


def _check_tls_config(ctx: _Ctx) -> None:
    saw = False
    for asset in ctx.assets:
        for port in asset.ports:
            tls, tls_present = _tls_of(port, asset.asset_id, ctx)
            if not tls_present or tls.get("enabled") is not True:
                continue
            versions = _as_list(tls.get("versions") or tls.get("version"))
            ciphers = _as_list(tls.get("ciphers") or tls.get("cipher_suites"))
            if not versions and not ciphers:
                continue
            saw = True
            weak_versions = [v for v in versions if _WEAK_VERSION_RE.search(v.replace("_", "."))]
            weak_high = [c for c in ciphers if _WEAK_CIPHER_HIGH_RE.search(c)]
            weak_med = [c for c in ciphers if _WEAK_CIPHER_MED_RE.search(c) and c not in weak_high]
            ssl_versions = [v for v in weak_versions if v.lower().replace(" ", "").startswith(("sslv2", "sslv3", "ssl2", "ssl3"))]
            if ssl_versions:
                severity = Severity.HIGH
            elif weak_versions or weak_high:
                severity = Severity.HIGH if weak_high else Severity.MEDIUM
            elif weak_med:
                severity = Severity.MEDIUM
            else:
                continue
            parts: list[str] = []
            if weak_versions:
                parts.append("弱版本 " + "、".join(weak_versions[:6]))
            if weak_high or weak_med:
                parts.append("弱套件 " + "、".join((weak_high + weak_med)[:6]))
            ctx.add(
                "NET-03",
                f"{asset.asset_id}:{port['port']}",
                "TLS 配置存在风险：" + "；".join(parts),
                severity=severity,
                evidence_ref=f"assets[{asset.asset_id}].ports[{port['port']}].tls",
            )
    if saw:
        ctx.mark("NET-03")
    else:
        ctx.skip("NET-03", "未提供 TLS 版本/套件证据")


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        if len(text) >= 10 and text[4] == "-" and text[7] == "-":
            return date.fromisoformat(text[:10])
    except ValueError:
        return None
    return None


def _check_certificates(ctx: _Ctx) -> None:
    saw = False
    for asset in ctx.assets:
        exposure = _exposure(asset.raw)
        for port in asset.ports:
            tls, tls_present = _tls_of(port, asset.asset_id, ctx)
            cert = tls.get("cert") if tls_present else None
            if not isinstance(cert, Mapping) or not cert:
                continue
            saw = True
            issues: list[tuple[Severity, str, bool]] = []
            not_after = _parse_date(cert.get("not_after"))
            if cert.get("not_after") not in (None, ""):
                if not_after is None:
                    issues.append((Severity.LOW, "证书有效期格式无法解析，待核实", True))
                else:
                    days_left = (not_after - ctx.today).days
                    if days_left < 0:
                        sev = Severity.CRITICAL if exposure == "public" else Severity.HIGH
                        issues.append((sev, f"证书已过期 {-days_left} 天（not_after={not_after.isoformat()}）", False))
                    elif days_left <= 30:
                        issues.append((Severity.MEDIUM, f"证书将在 {days_left} 天内到期（not_after={not_after.isoformat()}）", False))
            if cert.get("self_signed") is True:
                issues.append((Severity.MEDIUM, "证书为自签名证书", False))
            if cert.get("hostname_match") is False:
                issues.append((Severity.HIGH, "证书主机名与资产不匹配", False))
            key_bits = _as_int(cert.get("key_bits"))
            if key_bits is not None:
                key_type = _clean(cert.get("key_type") or "RSA").lower()
                minimum = 256 if key_type in {"ec", "ecdsa"} else 2048
                if key_bits < minimum:
                    issues.append((Severity.HIGH, f"证书密钥长度不足（{key_type.upper()} {key_bits} < {minimum}）", False))
            if not issues:
                continue
            order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
            severity = sorted((item[0] for item in issues), key=lambda s: order[s])[0]
            manual = any(item[2] for item in issues)
            ctx.add(
                "NET-04",
                f"{asset.asset_id}:{port['port']}",
                "证书问题：" + "；".join(item[1] for item in issues),
                severity=severity,
                needs_manual=manual,
                evidence_ref=f"assets[{asset.asset_id}].ports[{port['port']}].tls.cert",
            )
    if saw:
        ctx.mark("NET-04")
    else:
        ctx.skip("NET-04", "未提供 TLS 证书证据")


def _check_exposed_services(ctx: _Ctx) -> None:
    saw = False
    for asset in ctx.assets:
        exposure = _exposure(asset.raw)
        for port in asset.ports:
            number = port["port"]
            service = port.get("service", "")
            if number in _DATA_PORTS:
                name, base = _DATA_PORTS[number], Severity.CRITICAL
            elif number in _MANAGEMENT_PORTS:
                name, base = _MANAGEMENT_PORTS[number], Severity.HIGH
            elif service in {"ssh", "rdp", "vnc", "ms-wbt-server"} and number not in _PLAINTEXT_PORTS:
                name, base = service.upper(), Severity.HIGH
            else:
                continue
            saw = True
            target = f"{asset.asset_id}:{number}/{port['protocol']}"
            if exposure == "public":
                ctx.add(
                    "NET-05",
                    target,
                    f"{name} 服务暴露于公网（exposure=public）",
                    severity=base,
                    needs_manual=False,
                    evidence_ref=f"assets[{asset.asset_id}].ports[{number}]",
                )
            elif exposure == "unknown":
                ctx.add(
                    "NET-05",
                    target,
                    f"{name} 端口开放但未提供暴露范围，是否对公网开放待核实",
                    severity=Severity.MEDIUM,
                    needs_manual=True,
                    evidence_ref=f"assets[{asset.asset_id}].ports[{number}]",
                )
    if saw:
        ctx.mark("NET-05")
    else:
        ctx.skip("NET-05", "未发现管理端口或数据服务端口证据")


def _parse_port_ranges(value: Any) -> tuple[list[tuple[int, int]], bool]:
    """返回（端口区间列表, 是否解析成功）。空/任意表示全部端口。"""
    if value is None or (isinstance(value, str) and value.strip().lower() in {"", "*", "all", "any"}):
        return [(0, 65535)], True
    if isinstance(value, bool):
        return [], False
    if isinstance(value, int):
        if 0 <= value <= 65535:
            return [(value, value)], True
        return [], False
    if isinstance(value, str):
        ranges: list[tuple[int, int]] = []
        for part in value.replace(" ", "").split(","):
            if not part:
                continue
            if "-" in part:
                lo_s, _, hi_s = part.partition("-")
                lo, hi = _as_int(lo_s), _as_int(hi_s)
                if lo is None or hi is None or lo < 0 or hi > 65535 or lo > hi:
                    return [], False
                ranges.append((lo, hi))
            else:
                port = _as_int(part)
                if port is None or not (0 <= port <= 65535):
                    return [], False
                ranges.append((port, port))
        if not ranges:
            return [(0, 65535)], True
        return ranges, True
    return [], False


def _ranges_all(ranges: list[tuple[int, int]]) -> bool:
    return any(lo == 0 and hi >= 65535 for lo, hi in ranges) or sum(hi - lo + 1 for lo, hi in ranges) >= 65536


def _ranges_span(ranges: list[tuple[int, int]]) -> int:
    return sum(hi - lo + 1 for lo, hi in ranges)


def _ranges_hit(ranges: list[tuple[int, int]], ports: set[int]) -> set[int]:
    return {port for port in ports if any(lo <= port <= hi for lo, hi in ranges)}


def _check_firewall(ctx: _Ctx, package: Mapping[str, Any]) -> None:
    rules = package.get("firewall_rules")
    defaults_present = any(key in package for key in ("default_policy", "default_ingress", "default_egress"))
    if rules is not None and not isinstance(rules, list):
        ctx.note("firewall_rules 字段不是数组，已跳过规则核查")
        rules = None
    rule_items = rules or []
    saw = defaults_present or bool(rule_items)
    if isinstance(rules, list):
        ctx.scanned["firewall_rules"] = len(rule_items)
    for idx, rule in enumerate(rule_items):
        if not isinstance(rule, Mapping):
            ctx.note(f"firewall_rules 第 {idx + 1} 条不是对象，已跳过")
            continue
        rule_id = _clean(rule.get("id") or f"rule#{idx + 1}", 80) or f"rule#{idx + 1}"
        action = _clean(rule.get("action") or "allow").lower()
        if action not in {"allow", "accept", "permit"}:
            continue
        direction = _clean(rule.get("direction") or "ingress").lower()
        protocol = _clean(rule.get("protocol") or "tcp").lower()
        raw_ports = rule.get("port_range", rule.get("ports", rule.get("port")))
        ranges, ok = _parse_port_ranges(raw_ports)
        if not ok:
            ctx.note(f"防火墙规则 {rule_id} 的端口范围无法解析，已跳过")
            continue
        all_ports = protocol in {"all", "any", "-1", ""} or _ranges_all(ranges)
        if direction.startswith("egress") or direction.startswith("out"):
            destination = rule.get("destination", rule.get("cidr", rule.get("to")))
            if _clean(destination).lower() in _ANY_SOURCE and all_ports:
                ctx.add(
                    "NET-06",
                    rule_id,
                    f"出站规则 {rule_id} 对任意目的地放行全部端口/协议（egress any）",
                    severity=Severity.MEDIUM,
                    evidence_ref=f"firewall_rules[{rule_id}]",
                )
            continue
        source = rule.get("source", rule.get("cidr", rule.get("remote", rule.get("from"))))
        if _clean(source).lower() not in _ANY_SOURCE:
            continue
        if all_ports:
            ctx.add(
                "NET-06",
                rule_id,
                f"入站规则 {rule_id} 对任意来源（{_clean(source)}）放行全部端口/协议",
                severity=Severity.CRITICAL,
                evidence_ref=f"firewall_rules[{rule_id}]",
            )
            continue
        data_hits = _ranges_hit(ranges, set(_DATA_PORTS))
        mgmt_hits = _ranges_hit(ranges, set(_MANAGEMENT_PORTS))
        if data_hits:
            names = "、".join(sorted({f"{_DATA_PORTS[p]}({p})" for p in data_hits}))
            ctx.add(
                "NET-06",
                rule_id,
                f"入站规则 {rule_id} 对任意来源放行数据服务端口：{names}",
                severity=Severity.CRITICAL,
                evidence_ref=f"firewall_rules[{rule_id}]",
            )
        elif mgmt_hits:
            names = "、".join(sorted({f"{_MANAGEMENT_PORTS[p]}({p})" for p in mgmt_hits}))
            ctx.add(
                "NET-06",
                rule_id,
                f"入站规则 {rule_id} 对任意来源放行管理端口：{names}",
                severity=Severity.HIGH,
                evidence_ref=f"firewall_rules[{rule_id}]",
            )
        elif _ranges_span(ranges) > 1024:
            ctx.add(
                "NET-06",
                rule_id,
                f"入站规则 {rule_id} 对任意来源放行大范围端口（{_ranges_span(ranges)} 个）",
                severity=Severity.MEDIUM,
                evidence_ref=f"firewall_rules[{rule_id}]",
            )
    default_policy = _clean(package.get("default_policy")).lower()
    if _clean(package.get("default_ingress")).lower() in {"allow", "accept"} or default_policy in {"allow", "accept"}:
        ctx.add(
            "NET-06",
            "default_ingress",
            "防火墙默认入站策略为放行（default allow）",
            severity=Severity.HIGH,
            evidence_ref="default_ingress",
        )
    if _clean(package.get("default_egress")).lower() in {"allow", "accept"}:
        ctx.add(
            "NET-06",
            "default_egress",
            "防火墙默认出站策略为放行（default allow）",
            severity=Severity.MEDIUM,
            evidence_ref="default_egress",
        )
    if saw:
        ctx.mark("NET-06")
    else:
        ctx.skip("NET-06", "未提供防火墙规则或默认策略证据")


def _truthy_auth(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in {"", "none", "false", "missing", "no", "absent"}
    if isinstance(value, (list, tuple, dict)):
        return bool(value)
    return value is not None


def _check_email_auth(ctx: _Ctx, package: Mapping[str, Any]) -> None:
    dns = package.get("dns")
    if not isinstance(dns, list) or not dns:
        ctx.skip("NET-07", "未提供 DNS 邮件认证记录（SPF/DKIM/DMARC）")
        return
    saw = False
    for idx, item in enumerate(dns):
        if not isinstance(item, Mapping):
            continue
        if item.get("mail") is False:
            continue
        saw = True
        domain = _clean(item.get("domain") or item.get("name") or f"dns#{idx + 1}", 100) or f"dns#{idx + 1}"
        issues: list[tuple[Severity, str]] = []
        if not _truthy_auth(item.get("spf")):
            issues.append((Severity.MEDIUM, "缺少 SPF 记录"))
        if not _truthy_auth(item.get("dkim")):
            issues.append((Severity.MEDIUM, "缺少 DKIM 记录"))
        dmarc = item.get("dmarc")
        if not _truthy_auth(dmarc):
            issues.append((Severity.MEDIUM, "缺少 DMARC 记录"))
        elif isinstance(dmarc, str) and re.search(r"(?i)\bp\s*=\s*none\b", dmarc):
            issues.append((Severity.LOW, "DMARC 策略为 p=none（仅监控，未拦截）"))
        if not issues:
            continue
        severity = Severity.MEDIUM if any(sev is Severity.MEDIUM for sev, _ in issues) else Severity.LOW
        ctx.add(
            "NET-07",
            domain,
            "；".join(text for _, text in issues),
            severity=severity,
            evidence_ref=f"dns[{domain}]",
        )
    if saw:
        ctx.mark("NET-07")
    else:
        ctx.skip("NET-07", "DNS 记录中未包含可检查的邮件域（或 mail=false）")


def _check_dns_other(ctx: _Ctx, package: Mapping[str, Any]) -> None:
    dns = package.get("dns")
    if not isinstance(dns, list) or not dns:
        ctx.skip("NET-08", "未提供 DNS 扩展配置证据")
        return
    saw = False
    ext_keys = ("wildcard", "records", "cname_targets", "dangling_cname", "dnssec", "axfr_open", "zone_transfer_open", "allow_axfr")
    for idx, item in enumerate(dns):
        if not isinstance(item, Mapping):
            continue
        domain = _clean(item.get("domain") or item.get("name") or f"dns#{idx + 1}", 100) or f"dns#{idx + 1}"
        if not any(key in item for key in ext_keys):
            continue
        saw = True
        records = _as_list(item.get("records"))
        if item.get("wildcard") is True or any("*" in record for record in records):
            ctx.add(
                "NET-08",
                domain,
                "存在通配符 DNS 记录（*），可能扩大攻击面",
                severity=Severity.MEDIUM,
                evidence_ref=f"dns[{domain}].records",
            )
        targets = item.get("cname_targets")
        dangling: list[str] = []
        if isinstance(targets, list):
            for target in targets:
                if isinstance(target, Mapping) and target.get("dangling") is True:
                    dangling.append(_clean(target.get("target") or target.get("name") or "cname", 80) or "cname")
        if item.get("dangling_cname") is True:
            dangling.append("cname")
        if dangling:
            ctx.add(
                "NET-08",
                domain,
                "存在悬空 CNAME 指向（可能被子域接管）：" + "、".join(dangling[:5]),
                severity=Severity.HIGH,
                evidence_ref=f"dns[{domain}].cname_targets",
            )
        if item.get("dnssec") is False:
            ctx.add(
                "NET-08",
                domain,
                "未启用 DNSSEC",
                severity=Severity.LOW,
                evidence_ref=f"dns[{domain}].dnssec",
            )
        if any(item.get(key) is True for key in ("axfr_open", "zone_transfer_open", "allow_axfr")):
            ctx.add(
                "NET-08",
                domain,
                "允许任意来源 AXFR 区域传送",
                severity=Severity.HIGH,
                evidence_ref=f"dns[{domain}].axfr_open",
            )
    if saw:
        ctx.mark("NET-08")
    else:
        ctx.skip("NET-08", "DNS 记录未包含通配符/悬空 CNAME/DNSSEC/AXFR 字段")


def _check_segmentation(ctx: _Ctx, package: Mapping[str, Any]) -> None:
    segments = package.get("segments")
    if not isinstance(segments, list) or not segments:
        ctx.skip("NET-09", "未提供网络分段信息")
        return
    saw = False
    for idx, seg in enumerate(segments):
        if not isinstance(seg, Mapping):
            continue
        saw = True
        name = _clean(seg.get("name") or f"segment#{idx + 1}", 80) or f"segment#{idx + 1}"
        if seg.get("isolated") is False:
            ctx.add(
                "NET-09",
                name,
                "网段未启用隔离策略（isolated=false）",
                severity=Severity.MEDIUM,
                evidence_ref=f"segments[{name}].isolated",
            )
        if seg.get("flat_network") is True:
            ctx.add(
                "NET-09",
                name,
                "网络为扁平结构（flat_network=true），缺少分区隔离",
                severity=Severity.HIGH,
                evidence_ref=f"segments[{name}].flat_network",
            )
        zones = {_clean(zone).lower() for zone in _as_list(seg.get("zones") or seg.get("members"))}
        prod = bool(zones & {"prod", "production", "生产", "生产区"})
        risky = bool(zones & {"office", "public", "guest", "dev", "test", "办公", "公网", "测试"})
        if prod and risky:
            ctx.add(
                "NET-09",
                name,
                "生产区与办公/公网/测试区未隔离（zones 混布）",
                severity=Severity.MEDIUM,
                evidence_ref=f"segments[{name}].zones",
            )
    if saw:
        ctx.mark("NET-09")
    else:
        ctx.skip("NET-09", "segments 中没有可检查的网段对象")


def _check_inventory(ctx: _Ctx) -> None:
    if not ctx.assets:
        ctx.skip("NET-10", "未提供资产清单")
        return
    ctx.mark("NET-10")
    for asset in ctx.assets:
        exposure = _exposure(asset.raw)
        if asset.raw.get("in_inventory") is False:
            ctx.add(
                "NET-10",
                asset.asset_id,
                "资产未登记在资产清单中（疑似影子资产）",
                severity=Severity.HIGH,
                evidence_ref=f"assets[{asset.asset_id}].in_inventory",
            )
        if asset.raw.get("managed") is False:
            ctx.add(
                "NET-10",
                asset.asset_id,
                "资产未纳入统一管理（managed=false）",
                severity=Severity.MEDIUM,
                evidence_ref=f"assets[{asset.asset_id}].managed",
            )
        owner = _clean(asset.raw.get("owner")).lower()
        if owner in {"", "unknown", "none", "n/a", "-", "待补充", "未知"}:
            ctx.add(
                "NET-10",
                asset.asset_id,
                "资产缺少归属责任人（owner）",
                severity=Severity.MEDIUM if exposure == "public" else Severity.LOW,
                evidence_ref=f"assets[{asset.asset_id}].owner",
            )


def _check_wireless_vpn(ctx: _Ctx, package: Mapping[str, Any]) -> None:
    wireless = package.get("wireless")
    vpn = package.get("vpn")
    if wireless is None and vpn is None:
        ctx.skip("NET-11", "未提供无线与 VPN 配置")
        return
    saw = False
    if isinstance(wireless, list):
        ctx.scanned["wireless"] = len(wireless)
        saw = saw or bool(wireless)
        for idx, item in enumerate(wireless):
            if not isinstance(item, Mapping):
                continue
            name = _clean(item.get("name") or item.get("ssid") or f"wifi#{idx + 1}", 80) or f"wifi#{idx + 1}"
            security = _clean(item.get("security") or "open").lower()
            if security in {"open", "none", ""}:
                ctx.add("NET-11", name, "无线网络未启用加密（open）", severity=Severity.HIGH, evidence_ref=f"wireless[{name}].security")
            elif security == "wep":
                ctx.add("NET-11", name, "无线网络使用 WEP（可被快速破解）", severity=Severity.HIGH, evidence_ref=f"wireless[{name}].security")
            elif security in {"wpa", "wpa-tkip", "wpa1", "tkip"}:
                ctx.add("NET-11", name, "无线网络使用弱加密（WPA/TKIP）", severity=Severity.MEDIUM, evidence_ref=f"wireless[{name}].security")
            if item.get("wps") is True:
                ctx.add("NET-11", name, "无线网络启用 WPS（存在 PIN 暴力破解风险）", severity=Severity.MEDIUM, evidence_ref=f"wireless[{name}].wps")
    if isinstance(vpn, list):
        ctx.scanned["vpn"] = len(vpn)
        saw = saw or bool(vpn)
        for idx, item in enumerate(vpn):
            if not isinstance(item, Mapping):
                continue
            name = _clean(item.get("name") or f"vpn#{idx + 1}", 80) or f"vpn#{idx + 1}"
            protocol = _clean(item.get("protocol")).lower()
            if protocol in {"pptp", "l2tp-psk", "l2tp/ipsec-psk", "ikev1-psk"}:
                ctx.add("NET-11", name, f"VPN 使用弱协议 {protocol.upper()}", severity=Severity.HIGH, evidence_ref=f"vpn[{name}].protocol")
            if item.get("split_tunnel") is True:
                ctx.add("NET-11", name, "VPN 启用拆分隧道（split_tunnel=true）", severity=Severity.MEDIUM, evidence_ref=f"vpn[{name}].split_tunnel")
            if item.get("mfa") is False:
                ctx.add("NET-11", name, "VPN 未启用多因素认证（mfa=false）", severity=Severity.LOW, evidence_ref=f"vpn[{name}].mfa")


    if saw:
        ctx.mark("NET-11")
    else:
        ctx.skip("NET-11", "无线与 VPN 配置为空")


def _check_logging(ctx: _Ctx, package: Mapping[str, Any]) -> None:
    logging = package.get("logging")
    if not isinstance(logging, Mapping):
        ctx.skip("NET-12", "未提供日志监测配置")
        return
    keys = ("flow_logs", "audit_logs", "alerts", "retention_days")
    if not any(key in logging for key in keys):
        ctx.skip("NET-12", "logging 未包含 flow_logs/audit_logs/alerts/retention_days 检查项")
        return
    ctx.mark("NET-12")
    if logging.get("flow_logs") is False:
        ctx.add("NET-12", "flow_logs", "未开启网络流量日志（flow_logs=false）", severity=Severity.MEDIUM, evidence_ref="logging.flow_logs")
    if logging.get("audit_logs") is False:
        ctx.add("NET-12", "audit_logs", "未开启审计日志（audit_logs=false）", severity=Severity.HIGH, evidence_ref="logging.audit_logs")
    if logging.get("alerts") is False:
        ctx.add("NET-12", "alerts", "未配置安全告警（alerts=false）", severity=Severity.LOW, evidence_ref="logging.alerts")
    if "retention_days" in logging:
        retention = _as_int(logging.get("retention_days"))
        if retention is None:
            ctx.add("NET-12", "retention_days", "日志留存天数格式无法识别，待核实", severity=Severity.LOW, needs_manual=True, evidence_ref="logging.retention_days")
        elif retention < MIN_LOG_RETENTION_DAYS:
            ctx.add(
                "NET-12",
                "retention_days",
                f"日志留存 {retention} 天，少于基线 {MIN_LOG_RETENTION_DAYS} 天",
                severity=Severity.MEDIUM,
                evidence_ref="logging.retention_days",
            )


def _check_http_headers(ctx: _Ctx) -> None:
    saw = False
    required = (
        ("strict-transport-security", Severity.MEDIUM),
        ("content-security-policy", Severity.MEDIUM),
        ("x-content-type-options", Severity.LOW),
        ("x-frame-options", Severity.LOW),
        ("referrer-policy", Severity.LOW),
    )
    for asset in ctx.assets:
        headers = asset.raw.get("headers")
        if not isinstance(headers, Mapping):
            continue
        saw = True
        lowered = {_clean(key).lower(): _clean(value, 300) for key, value in headers.items()}
        csp = lowered.get("content-security-policy", "")
        frame_ok = "x-frame-options" in lowered or "frame-ancestors" in csp.lower()
        missing: list[tuple[str, Severity]] = []
        for header, sev in required:
            if header == "x-frame-options" and frame_ok:
                continue
            if header not in lowered or not lowered[header]:
                missing.append((header, sev))
        if missing:
            severity = Severity.MEDIUM if any(sev is Severity.MEDIUM for _, sev in missing) else Severity.LOW
            ctx.add(
                "NET-13",
                asset.asset_id,
                "缺少安全响应头：" + "、".join(header for header, _ in missing),
                severity=severity,
                evidence_ref=f"assets[{asset.asset_id}].headers",
            )
        cookie_values: list[str] = []
        if "set-cookie" in lowered:
            cookie_values.append(lowered["set-cookie"])
        raw_cookie = asset.raw.get("set_cookie")
        if isinstance(raw_cookie, str):
            cookie_values.append(_clean(raw_cookie, 300))
        elif isinstance(raw_cookie, list):
            cookie_values.extend(_clean(v, 300) for v in raw_cookie if isinstance(v, str))
        for cookie in cookie_values:
            low = cookie.lower()
            lacks = [flag for flag in ("secure", "httponly") if flag not in low]
            if lacks:
                ctx.add(
                    "NET-13",
                    asset.asset_id,
                    "Cookie 缺少属性：" + "、".join(flag.capitalize() for flag in lacks),
                    severity=Severity.MEDIUM,
                    evidence_ref=f"assets[{asset.asset_id}].headers.set-cookie",
                )
                break
    if saw:
        ctx.mark("NET-13")
    else:
        ctx.skip("NET-13", "未提供 HTTP 响应头证据")


def _check_snmp(ctx: _Ctx) -> None:
    saw = False
    for asset in ctx.assets:
        exposure = _exposure(asset.raw)
        snmp = asset.raw.get("snmp")
        snmp_ports = [port for port in asset.ports if port["port"] == 161 or port.get("service") == "snmp"]
        if not isinstance(snmp, Mapping) and not snmp_ports:
            continue
        saw = True
        target = f"{asset.asset_id}:snmp"
        if not isinstance(snmp, Mapping):
            ctx.add(
                "NET-14",
                target,
                "开放 SNMP 端口但未提供版本/团体字配置，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"assets[{asset.asset_id}].ports[161]",
            )
            continue
        version = _clean(snmp.get("version") or "").lower()
        if version in {"1", "v1", "2", "2c", "v2", "v2c"}:
            severity, manual = _exposure_adjust(Severity.HIGH, exposure)
            ctx.add(
                "NET-14",
                target,
                f"使用明文 SNMP {version.upper()}（缺少认证与加密），暴露范围：{_EXPOSURE_LABEL[exposure]}",
                severity=severity,
                needs_manual=manual,
                evidence_ref=f"assets[{asset.asset_id}].snmp.version",
            )
        community = _clean(snmp.get("community")).lower()
        if community in _WEAK_COMMUNITIES:
            severity, manual = _exposure_adjust(Severity.HIGH, exposure)
            ctx.add(
                "NET-14",
                target,
                "使用默认或弱 SNMP 团体字",
                severity=severity,
                needs_manual=manual,
                evidence_ref=f"assets[{asset.asset_id}].snmp.community",
            )
        if version in {"3", "v3"} and (snmp.get("auth") is False or snmp.get("privacy") is False):
            ctx.add(
                "NET-14",
                target,
                "SNMPv3 未启用认证或加密（authPriv 不完整）",
                severity=Severity.HIGH,
                evidence_ref=f"assets[{asset.asset_id}].snmp",
            )
    if saw:
        ctx.mark("NET-14")
    else:
        ctx.skip("NET-14", "未提供 SNMP 配置或端口证据")


def _apply_notes(package: Mapping[str, Any], ctx: _Ctx) -> None:
    raw_notes = package.get("notes")
    if isinstance(raw_notes, list):
        for note in raw_notes[:20]:
            if isinstance(note, str) and note.strip():
                ctx.note(note)


class NetworkAuditor:
    """网络安全审计引擎（确定性规则 + 可选台账留痕）。"""

    role = "network_auditor"

    def __init__(self, now: Callable[[], datetime] | None = None):
        self._now = now or datetime.now

    def audit(
        self,
        package: Mapping[str, Any],
        *,
        subject: str | None = None,
        audit_id: str | None = None,
        ledger: Any = None,
        actor: str = "agent:network-auditor",
    ) -> AuditReport:
        if not isinstance(package, Mapping):
            raise AuditInputError("网络审计包必须为 JSON 对象")
        schema = package.get("schema")
        if schema is not None and schema != SCHEMA:
            raise AuditInputError("不支持的网络审计包 schema")
        moment = self._now()
        ctx = _Ctx(today=moment.date())
        _apply_notes(package, ctx)
        _load_assets(package, ctx)
        _check_plaintext(ctx)
        _check_tls_enabled(ctx)
        _check_tls_config(ctx)
        _check_certificates(ctx)
        _check_exposed_services(ctx)
        _check_firewall(ctx, package)
        _check_email_auth(ctx, package)
        _check_dns_other(ctx, package)
        _check_segmentation(ctx, package)
        _check_inventory(ctx)
        _check_wireless_vpn(ctx, package)
        _check_logging(ctx, package)
        _check_http_headers(ctx)
        _check_snmp(ctx)
        # 没有任何输入证据时，把未提及的规则记为未执行
        for spec in NETWORK_RULES:
            if spec.rule_id not in ctx.rules_checked and spec.rule_id not in ctx.skipped:
                ctx.skip(spec.rule_id, "输入包未提供该规则所需的证据字段")
        reported_subject = _clean(subject or package.get("subject") or package.get("name") or "未命名网络对象", 160)
        report = AuditReport(
            audit_id=audit_id or new_audit_id(AuditDomain.NETWORK, moment),
            domain=AuditDomain.NETWORK,
            subject=reported_subject or "未命名网络对象",
            started_at=moment.isoformat(timespec="seconds"),
            finished_at=datetime.now().isoformat(timespec="seconds"),
            findings=ctx.findings,
            scanned=ctx.scanned,
            rules_checked=sorted(ctx.rules_checked),
            skipped_rules=ctx.skipped,
            notes=ctx.notes,
        )
        finalize_report(report)
        if ledger is not None:
            record_report(ledger, report, actor=actor)
        return report


def audit_network(package: Mapping[str, Any], **kwargs: Any) -> AuditReport:
    return NetworkAuditor().audit(package, **kwargs)


def assets_from_nmap(xml_text: str) -> list[dict[str, Any]]:
    """从 Nmap XML（-oX）提取 up 主机的开放端口；不支持 DOCTYPE/ENTITY。"""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise AuditInputError("Nmap XML 内容为空")
    head = xml_text[:4096].upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise AuditInputError("Nmap XML 不支持 DOCTYPE/ENTITY 声明")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuditInputError("Nmap XML 解析失败") from exc
    if root.tag != "nmaprun":
        raise AuditInputError("不是 Nmap XML（缺少 nmaprun 根节点）")
    assets: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        address = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                address = _clean(addr.get("addr"), 64)
                break
        if not address:
            address = f"host-{len(assets) + 1}"
        hostname = ""
        node = host.find("hostnames/hostname")
        if node is not None:
            hostname = _clean(node.get("name"), 100)
        ports: list[dict[str, Any]] = []
        for port_el in host.findall("ports/port"):
            state = port_el.find("state")
            if state is not None and state.get("state") != "open":
                continue
            port = _as_int(port_el.get("portid"))
            if port is None or not (1 <= port <= 65535):
                continue
            entry: dict[str, Any] = {"port": port, "protocol": _clean(port_el.get("protocol") or "tcp").lower()[:12]}
            service = port_el.find("service")
            if service is not None:
                name = _clean(service.get("name")).lower()[:40]
                if name:
                    entry["service"] = name
                product = " ".join(part for part in (service.get("product"), service.get("version")) if part)
                if product:
                    entry["product"] = _clean(product, 80)
            ports.append(entry)
        assets.append(
            {
                "id": address,
                "name": hostname or address,
                "kind": "host",
                "exposure": "unknown",
                "ports": ports,
                "tags": ["nmap"],
            }
        )
    if not assets:
        raise AuditInputError("Nmap XML 中未发现状态为 up 的主机")
    return assets


def package_from_nmap(xml_text: str, subject: str = "Nmap 扫描结果") -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "subject": subject,
        "assets": assets_from_nmap(xml_text),
        "notes": ["Nmap XML 仅提供端口与服务信息，暴露范围与 TLS 详情未提供，相关条目已标待核实"],
    }


def load_package(path: str | Path) -> dict[str, Any]:
    """读取 JSON 审计包或 Nmap XML；异常只返回安全说明，不回显原文。"""
    file_path = Path(path)
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise AuditInputError(f"审计包无法读取（{exc.__class__.__name__}）") from exc
    if len(raw) > MAX_PACKAGE_BYTES:
        raise AuditInputError(f"审计包超过大小上限（{MAX_PACKAGE_BYTES} 字节）")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditInputError("审计包不是有效的 UTF-8 文本") from exc
    if file_path.suffix.lower() == ".xml" or text.lstrip().startswith("<"):
        return package_from_nmap(text, subject=file_path.stem)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditInputError("审计包不是有效的 JSON") from exc
    if not isinstance(data, dict):
        raise AuditInputError("审计包必须为 JSON 对象")
    schema = data.get("schema")
    if schema is not None and schema != SCHEMA:
        raise AuditInputError("不支持的网络审计包 schema")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m menshen.netaudit", description="门神网络安全审计")
    parser.add_argument("--package", "-p", required=True, help="网络审计包（JSON）或 Nmap XML 路径")
    parser.add_argument("--subject", help="覆盖审计对象名称")
    parser.add_argument("--ledger", default="out/audit/audit.db", help="台账数据库路径（默认 out/audit/audit.db）")
    parser.add_argument("--out", default="out/audit", help="报告输出目录（默认 out/audit）")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON 结果到标准输出")
    parser.add_argument("--no-ledger", action="store_true", help="不写台账（仅本地试跑）")
    args = parser.parse_args(argv)
    try:
        package = load_package(args.package)
        ledger = None
        if not args.no_ledger:
            from .ledger import Ledger

            ledger = Ledger(args.ledger)
        report = NetworkAuditor().audit(package, subject=args.subject, ledger=ledger)
        md_path = write_report(report, args.out)
        json_path = write_json(report, args.out)
        if ledger is not None:
            ledger.close()
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            counts = report.counts
            print(f"审计编号 {report.audit_id} 结论 {report.verdict.value}（{report.verdict.label}）")
            print(f"发现 {counts['total']} 项：critical {counts['critical']} / high {counts['high']} / medium {counts['medium']} / low {counts['low']}；待核实 {report.pending_verification} 项")
            print(f"报告：{md_path}")
            print(f"JSON：{json_path}")
        return cli_exit_code(report)
    except AuditInputError as exc:
        print(f"输入错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
