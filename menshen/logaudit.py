"""日志安全审计：对日志源配置、告警策略与日志样本做确定性检查（logaudit.py）。

输入是“日志审计包”（JSON 对象），不连接目标系统、不执行任何代码。检查 14 条规则：

    LOG-01 日志源未启用/采集缺失              LOG-08 时间同步缺失（NTP）
    LOG-02 关键日志源覆盖不足                 LOG-09 日志样本含敏感信息（仅计数）
    LOG-03 日志留存期限不足                   LOG-10 日志注入/控制字符风险
    LOG-04 日志完整性保护缺失                 LOG-11 关键审计字段缺失或样本不可解析
    LOG-05 日志传输未加密                     LOG-12 日志告警与监测缺失
    LOG-06 日志存储未加密或弱加密             LOG-13 生产环境开启调试日志级别
    LOG-07 日志访问控制过宽                   LOG-14 日志管理操作未留痕/清除类事件

约定：
- 缺少关键证据字段时输出低/中级别且 ``needs_manual=True`` 的「待核实」条目；
- 样本扫描只返回敏感信息类别与条数，不保存原始日志、证件号、手机号或凭据；
- 发现文本只包含日志源编号、配置项与固定说明，报告渲染前再经 md_cell 转义。

CLI：
    python -m menshen.logaudit --package logs.json [--ledger out/audit/audit.db] [--out out/audit] [--json]
退出码：0=通过/需关注（WARN），1=不通过（FAIL），2=输入错误。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .audit import (
    AuditDomain,
    AuditFinding,
    AuditInputError,
    AuditReport,
    cli_exit_code,
    finalize_report,
    new_audit_id,
    record_report,
    write_json,
    write_report,
)
from .models import Severity
from .policy import MIN_LOG_RETENTION_DAYS
from .redact import BANK_CARD_RE, EMAIL_RE, ID_CARD_RE, PHONE_RE, SECRET_RE

SCHEMA = "menshen.log_audit/v1"
MAX_PACKAGE_BYTES = 8 * 1024 * 1024
_LABEL_LIMIT = 120
_MAX_SCAN_CHARS = 8000
_MAX_SCAN_DEPTH = 3

_WEAK_ALGOS = frozenset({"none", "plain", "base64", "des", "3des", "rc4", "md5", "xor"})
_WEAK_INTEGRITY_ALGOS = frozenset({"md5", "sha1", "crc32", "adler32", "none", "plain"})
_SECURE_PROTOCOLS = frozenset(
    {"tls", "tls1.2", "tls1.3", "ssl", "https", "dtls", "mtls", "wss", "grpcs", "syslog-tls", "relp-tls"}
)
_PLAINTEXT_PROTOCOLS = frozenset(
    {"udp", "tcp", "plain", "plaintext", "http", "syslog", "syslog-udp", "syslog-tcp", "ftp", "snmp"}
)
_DISABLED_STATUS = frozenset({"disabled", "off", "stopped", "inactive", "paused", "关闭", "停用"})
_ENABLED_STATUS = frozenset({"enabled", "on", "running", "active", "开启", "启用"})
_NON_PROD_ENVS = frozenset({"dev", "development", "test", "testing", "local"})
_CORE_TYPES = ("auth", "audit", "security")
_EXTENDED_TYPES = ("network", "db", "app", "cloud")
_CRITICAL_TYPES = frozenset({"auth", "audit", "security"})
_TYPE_ALIASES = {
    "authentication": "auth",
    "authn": "auth",
    "login": "auth",
    "audit_log": "audit",
    "database": "db",
    "application": "app",
    "firewall": "network",
    "waf": "network",
    "ids": "network",
    "ips": "network",
    "vpn": "network",
    "dns": "network",
    "kubernetes": "cloud",
    "k8s": "cloud",
    "os": "system",
    "host": "system",
}
_TYPE_LABEL = {
    "auth": "认证/登录",
    "audit": "审计",
    "security": "安全设备",
    "network": "网络",
    "db": "数据库",
    "app": "应用",
    "cloud": "云服务",
    "system": "主机系统",
}
_FIELD_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("timestamp", ("timestamp", "time", "ts", "@timestamp", "datetime", "event_time")),
    ("actor", ("actor", "user", "username", "subject", "principal", "uid", "account")),
    ("action", ("action", "event", "event_type", "operation", "activity", "method")),
    ("result", ("result", "status", "outcome", "success")),
)
_ROLE_FIELDS = {
    "actor": ("actor", "user", "username", "subject", "principal", "uid", "account"),
    "action": ("action", "event", "event_type", "operation", "activity", "method"),
    "result": ("result", "status", "outcome", "success"),
}
_TAMPER_ACTIONS = frozenset(
    {
        "clear_log",
        "clear_logs",
        "delete_log",
        "delete_logs",
        "truncate_log",
        "truncate_logs",
        "purge_log",
        "purge_logs",
        "remove_log",
        "remove_logs",
        "wipe_logs",
        "clear_audit_log",
        "delete_audit_log",
        "disable_logging",
        "stop_logging",
        "disable_audit",
        "stop_audit",
    }
)
_SUCCESS_RESULTS = frozenset({"success", "succeeded", "ok", "allow", "allowed", "true", "1", "completed", "passed"})
_CONTROL_RE = re.compile(
    r"[\r\n\x00\x1b\x07\x08\x0b\x0c\x7f\x80-\x9f\u2028\u2029]|%0[ad]",
    re.IGNORECASE,
)
_LOG_CRED_RE = re.compile(
    r"(?i)(?:\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key"
    r"|client[_-]?secret|credential|session[_-]?id)\b\s*[:=]\s*[^\s,;\"']{4,}"
    r"|密码\s*[:=]\s*\S{4,}"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|\bsk-[A-Za-z0-9]{16,})"
)
_KIND_LABEL = {
    "resident_id": "公民身份号码",
    "bank_card": "银行卡号",
    "phone": "移动电话号码",
    "email": "邮箱地址",
    "credential": "密钥/口令",
}
_KIND_SEVERITY = {
    "credential": Severity.CRITICAL,
    "resident_id": Severity.HIGH,
    "bank_card": Severity.HIGH,
    "phone": Severity.MEDIUM,
    "email": Severity.MEDIUM,
}

_LOG_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "LOG-01",
        "collection",
        "日志源未启用或采集缺失",
        "启用全部关键日志源并接入统一采集；任何停用日志采集的变更需经审批并登记例外。",
        "CWE-778",
    ),
    (
        "LOG-02",
        "coverage",
        "关键日志源覆盖不足",
        "补齐认证、审计、安全设备以及网络/数据库/应用/云服务日志的采集覆盖。",
        "CWE-778",
    ),
    (
        "LOG-03",
        "retention",
        "日志留存期限不足",
        "日志留存不少于 180 天（网络安全法要求），按业务与合规要求设置到期归档/清理策略。",
        "CWE-778",
    ),
    (
        "LOG-04",
        "integrity",
        "日志完整性保护缺失",
        "为审计日志启用哈希链或数字签名（HMAC/RSA/Ed25519），防止日志被静默篡改或删除。",
        "CWE-345",
    ),
    (
        "LOG-05",
        "transport",
        "日志传输未加密",
        "日志转发/集中采集使用 TLS 加密通道并校验对端证书，禁止 UDP/明文 syslog 传输。",
        "CWE-319",
    ),
    (
        "LOG-06",
        "storage_encryption",
        "日志存储未加密或弱加密",
        "日志存储启用 AES-256 等强加密，密钥由 KMS 托管并定期轮换，禁止 DES/3DES/RC4/ECB。",
        "CWE-311",
    ),
    (
        "LOG-07",
        "access_control",
        "日志访问控制过宽",
        "关闭公网/匿名访问与通配授权，按最小权限配置日志查询与导出主体并保留访问记录。",
        "CWE-284",
    ),
    (
        "LOG-08",
        "time_sync",
        "日志时间同步缺失",
        "为日志源与采集节点启用 NTP 时间同步并监控时钟偏移，保证事件时间线可追溯。",
        "CWE-662",
    ),
    (
        "LOG-09",
        "sensitive_data",
        "日志样本含敏感信息",
        "禁止在日志中记录明文口令、令牌、身份证号、银行卡号等敏感信息；敏感字段脱敏或仅记录标识。",
        "CWE-532",
    ),
    (
        "LOG-10",
        "log_injection",
        "日志注入/控制字符风险",
        "对写入日志的用户输入做换行、控制字符与转义序列过滤，防止伪造日志条目或终端注入。",
        "CWE-117",
    ),
    (
        "LOG-11",
        "audit_fields",
        "关键审计字段缺失或样本不可解析",
        "审计事件统一为结构化 JSON，至少包含 timestamp/actor/action/result 字段并规范字段命名。",
        "CWE-778",
    ),
    (
        "LOG-12",
        "alerting",
        "日志告警与监测缺失",
        "配置并启用日志告警规则（异常登录、权限变更、日志清除等），接入 SIEM/告警通道并定期演练。",
        "CWE-778",
    ),
    (
        "LOG-13",
        "debug_level",
        "调试日志级别开启或配置不当",
        "生产环境关闭 debug/trace 日志级别，通过环境隔离的配置管理日志级别。",
        "CWE-489",
    ),
    (
        "LOG-14",
        "management_audit",
        "日志管理操作未留痕或存在清除事件",
        "日志配置变更、删除与停采集操作纳入审计并双人复核；对日志清除/停采集类成功事件实时告警。",
        "CWE-778",
    ),
)
LOG_RULE_MAP = {rule[0]: rule for rule in _LOG_RULES}


@dataclass(frozen=True)
class LogAuditPolicy:
    """日志审计阈值策略（非法取值直接 ValueError）。"""

    min_retention_days: int = MIN_LOG_RETENTION_DAYS
    short_retention_days: int = 30
    max_sample_events: int = 5000

    def __post_init__(self) -> None:
        for name in ("min_retention_days", "short_retention_days", "max_sample_events"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} 必须为正整数")
        if self.short_retention_days > self.min_retention_days:
            raise ValueError("short_retention_days 不得大于 min_retention_days")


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
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"true", "yes", "1", "enabled", "on"}:
            return True
        if low in {"false", "no", "0", "disabled", "off"}:
            return False
    return None


def _norm_type(value: Any) -> str:
    text = _clean(value, 40).lower()
    return _TYPE_ALIASES.get(text, text)


def _is_weak_algo(algo: str) -> bool:
    low = (algo or "").strip().lower()
    if not low:
        return False
    return low in _WEAK_ALGOS or low.startswith(("des", "rc4", "md5", "xor")) or "ecb" in low


def _source_enabled(raw: Mapping[str, Any]) -> tuple[bool | None, bool]:
    if "enabled" in raw:
        return _flag(raw.get("enabled")), True
    status = raw.get("status")
    if isinstance(status, str):
        low = status.strip().lower()
        if low in _DISABLED_STATUS:
            return False, True
        if low in _ENABLED_STATUS:
            return True, True
    return None, False


def _is_critical_type(stype: str) -> bool:
    return stype in _CRITICAL_TYPES


def _is_sensitive_source(raw: Mapping[str, Any], stype: str) -> bool:
    if stype in _CRITICAL_TYPES:
        return True
    for key in ("sensitive", "contains_personal_data", "personal_data"):
        if _flag(raw.get(key)) is True:
            return True
    return False


def _iter_strings(value: Any, depth: int = 0) -> list[str]:
    if depth > _MAX_SCAN_DEPTH:
        return []
    if isinstance(value, str):
        return [value[:_MAX_SCAN_CHARS]]
    if isinstance(value, Mapping):
        out: list[str] = []
        for item in value.values():
            out.extend(_iter_strings(item, depth + 1))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_iter_strings(item, depth + 1))
        return out
    return []


def _as_event(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{") and text.endswith("}"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return None
            if isinstance(parsed, dict):
                return parsed
    return None


def _first_field(event: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in event and event[key] not in (None, "", [], {}):
            return event[key]
    return None


@dataclass
class _Ctx:
    policy: LogAuditPolicy
    default_retention: int | None = None
    findings: list[AuditFinding] = field(default_factory=list)
    rules_checked: set[str] = field(default_factory=set)
    skipped: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    scanned: dict[str, Any] = field(default_factory=dict)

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
        _, category, title, remediation, default_cwe = LOG_RULE_MAP[rule_id]
        self.findings.append(
            AuditFinding(
                rule_id=rule_id,
                domain=AuditDomain.LOG,
                category=category,
                title=title,
                severity=severity or Severity.MEDIUM,
                target=_clean(target, 160),
                message=_clean(message, 400),
                remediation=remediation,
                cwe=cwe if cwe is not None else default_cwe,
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


def _retention_value(raw: Mapping[str, Any], default: int | None) -> tuple[int | None, bool]:
    """返回 (留存天数, 是否声明)。声明的值非法时返回 (None, True)。"""
    if "retention_days" in raw:
        value = raw.get("retention_days")
    elif "retention" in raw:
        retention = raw.get("retention")
        if isinstance(retention, Mapping):
            value = retention.get("days", retention.get("retention_days"))
        else:
            value = retention
    elif default is not None:
        return default, True
    else:
        return None, False
    parsed = _as_int(value)
    if parsed is None:
        return None, True
    return parsed, True


def _integrity_status(raw: Mapping[str, Any]) -> tuple[str, str]:
    value = raw.get("integrity", raw.get("integrity_protection"))
    if value is None:
        return "missing", ""
    if isinstance(value, bool):
        return ("ok" if value else "none"), ""
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"", "none", "off", "disabled", "false", "no"}:
            return "none", low
        if low in _WEAK_INTEGRITY_ALGOS:
            return "weak", low
        return "ok", low
    if isinstance(value, Mapping):
        enabled = _flag(value.get("enabled"))
        algo = _clean(value.get("algorithm") or value.get("algo") or value.get("method") or "", 40).lower()
        if enabled is False:
            return "none", algo
        if algo in _WEAK_INTEGRITY_ALGOS:
            return "weak", algo
        if enabled is True:
            return "ok", algo or "enabled"
        if algo:
            return "ok", algo
        return "missing", ""
    return "unknown", ""


def _transport_status(raw: Mapping[str, Any]) -> tuple[str, str]:
    transport = raw.get("transport", raw.get("forwarding"))
    destination = raw.get("forwarded_to") or raw.get("destination") or raw.get("sink")
    has_destination = isinstance(destination, str) and bool(destination.strip())
    if transport is None and not has_destination:
        return "not_forwarded", ""
    if isinstance(transport, bool):
        return ("ok" if transport else "plaintext"), "bool"
    if isinstance(transport, str):
        proto = transport.strip().lower()
        if proto in _SECURE_PROTOCOLS or proto.startswith("tls"):
            return "ok", proto
        if proto in _PLAINTEXT_PROTOCOLS:
            return "plaintext", proto
        return "unknown", proto
    if isinstance(transport, Mapping):
        proto = _clean(transport.get("protocol") or transport.get("proto") or "", 40).lower()
        encrypted = _flag(transport.get("tls"))
        if encrypted is None:
            encrypted = _flag(transport.get("encrypted"))
        if encrypted is True:
            return "ok", proto or "tls"
        if encrypted is False:
            return "plaintext", proto
        if proto in _SECURE_PROTOCOLS or proto.startswith("tls"):
            return "ok", proto
        if proto in _PLAINTEXT_PROTOCOLS:
            return "plaintext", proto
        if _flag(transport.get("enabled")) is False and not proto:
            return "not_forwarded", ""
        return "unknown", proto or "未声明"
    return "unknown", ""


def _encryption_status(raw: Mapping[str, Any]) -> tuple[str, str]:
    value = raw.get("encryption", raw.get("storage_encryption", raw.get("encrypted")))
    if value is None:
        return "missing", ""
    if isinstance(value, bool):
        return ("ok" if value else "off"), ""
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"", "none", "off", "plain", "plaintext", "disabled", "false", "no"}:
            return "off", low
        if low in {"true", "yes", "on", "enabled"}:
            return "ok", low
        if _is_weak_algo(low):
            return "weak", low
        return "ok", low
    if isinstance(value, Mapping):
        enabled = _flag(value.get("enabled"))
        algo = _clean(value.get("algorithm") or value.get("algo") or value.get("cipher") or "", 40).lower()
        if enabled is False:
            return "off", algo
        if algo and _is_weak_algo(algo):
            return "weak", algo
        if enabled is True:
            return ("ok", algo) if algo else ("no_algo", "")
        if enabled is None:
            if algo:
                return ("weak" if _is_weak_algo(algo) else "ok"), algo
            return "missing", ""
    return "unknown", ""


def _access_info(raw: Mapping[str, Any]) -> dict[str, Any]:
    if "access" in raw:
        access = raw.get("access")
    elif "access_control" in raw:
        access = raw.get("access_control")
    else:
        access = None
    if access is None:
        flat_keys = [k for k in ("public", "anonymous", "principals", "least_privilege") if k in raw]
        if not flat_keys:
            return {"declared": False, "invalid": False}
        public = _flag(raw.get("public"))
        anonymous = _flag(raw.get("anonymous"))
        least = _flag(raw.get("least_privilege"))
        principals = raw.get("principals")
    elif isinstance(access, Mapping):
        public = _flag(access.get("public"))
        anonymous = _flag(access.get("anonymous"))
        least = _flag(access.get("least_privilege"))
        if least is None:
            least = _flag(access.get("minimal_privilege"))
        if least is None:
            least = _flag(access.get("rbac"))
        principals = access.get("principals")
    else:
        return {"declared": False, "invalid": True}
    if isinstance(principals, str):
        plist = [principals]
    elif isinstance(principals, (list, tuple)):
        plist = [str(item) for item in principals]
    else:
        plist = []
    wildcard = any(item.strip().lower() in {"*", "any", "public", "all", "anonymous", "everyone"} for item in plist)
    declared = any(v is not None for v in (public, anonymous, least)) or bool(plist)
    return {
        "declared": declared,
        "invalid": False,
        "public": public,
        "anonymous": anonymous,
        "least_privilege": least,
        "wildcard": wildcard,
    }


def _time_sync_value(raw: Mapping[str, Any]) -> tuple[bool | None, bool]:
    for key in ("time_sync", "ntp", "ntp_synced", "time_synchronized"):
        if key in raw:
            value = raw[key]
            if isinstance(value, Mapping):
                flag = _flag(value.get("enabled"))
                if flag is None:
                    flag = _flag(value.get("ntp"))
                if flag is None:
                    flag = _flag(value.get("sync"))
                return flag, True
            return _flag(value), True
    time_cfg = raw.get("time")
    if isinstance(time_cfg, Mapping):
        flag = _flag(time_cfg.get("ntp"))
        if flag is None:
            flag = _flag(time_cfg.get("sync"))
        return flag, True
    return None, False


def _debug_level(raw: Mapping[str, Any]) -> tuple[bool, str]:
    level = raw.get("level", raw.get("log_level"))
    if isinstance(level, str) and level.strip().lower() in {"debug", "trace", "verbose", "all", "dbg"}:
        return True, level.strip().lower()[:20]
    if isinstance(level, int) and not isinstance(level, bool) and level <= 10:
        return True, str(level)
    if "debug" in raw and _flag(raw.get("debug")) is True:
        return True, "debug=true"
    return False, "" if level is None else _clean(level, 20)


def _scan_log_samples(samples: list[Any]) -> tuple[Counter[str], int]:
    """只统计敏感信息类别与命中样本数，不保留任何原文。"""
    counts: Counter[str] = Counter()
    used = 0
    for item in samples:
        strings = _iter_strings(item)
        if not strings:
            continue
        used += 1
        blob = "\n".join(strings)
        if ID_CARD_RE.search(blob):
            counts["resident_id"] += 1
        if BANK_CARD_RE.search(blob):
            counts["bank_card"] += 1
        if PHONE_RE.search(blob):
            counts["phone"] += 1
        if EMAIL_RE.search(blob):
            counts["email"] += 1
        if SECRET_RE.search(blob) or _LOG_CRED_RE.search(blob):
            counts["credential"] += 1
    return counts, used


def _check_sources(sources: list[tuple[str, Mapping[str, Any]]], ctx: _Ctx) -> None:
    if not sources:
        ctx.add("LOG-01", "日志源清单", "未提供任何日志源，无法确认日志采集已启用", severity=Severity.HIGH)
        ctx.add("LOG-02", "日志源覆盖", "未覆盖关键日志源（auth/audit/security）", severity=Severity.HIGH)
        for rule_id in ("LOG-03", "LOG-04", "LOG-05", "LOG-06", "LOG-07", "LOG-08"):
            ctx.skip(rule_id, "未提供日志源条目")
        return

    covered: set[str] = set()
    policy = ctx.policy
    for name, raw in sources:
        stype = _norm_type(raw.get("type") or raw.get("source_type") or "")
        if stype:
            covered.add(stype)
        sensitive = _is_sensitive_source(raw, stype)
        type_text = stype or "未声明"

        # LOG-01 启用状态
        ctx.mark("LOG-01")
        enabled, declared = _source_enabled(raw)
        if enabled is False:
            severity = Severity.HIGH if _is_critical_type(stype) else Severity.MEDIUM
            ctx.add(
                "LOG-01",
                name,
                f"日志源 {name}（类型 {type_text}）未启用，采集已停止",
                severity=severity,
            )
        elif declared and enabled is None:
            ctx.add(
                "LOG-01",
                name,
                f"日志源 {name} 的启用状态配置不可解析，无法确认是否在采集",
                severity=Severity.LOW,
                needs_manual=True,
            )

        # LOG-03 留存期限
        ctx.mark("LOG-03")
        days, retention_declared = _retention_value(raw, ctx.default_retention)
        if not retention_declared:
            ctx.add(
                "LOG-03",
                name,
                f"日志源 {name} 未声明留存期限，无法确认是否满足 ≥{policy.min_retention_days} 天要求",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif days is None:
            ctx.add(
                "LOG-03",
                name,
                f"日志源 {name} 的留存期限配置不可解析",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif days <= 0:
            ctx.add(
                "LOG-03",
                name,
                f"日志源 {name} 的留存期限配置非法（{days} 天）",
                severity=Severity.MEDIUM,
                needs_manual=True,
            )
        elif days < policy.short_retention_days:
            ctx.add(
                "LOG-03",
                name,
                f"日志源 {name} 留存仅 {days} 天，低于最低要求（≥{policy.min_retention_days} 天）且不足 {policy.short_retention_days} 天",
                severity=Severity.HIGH,
            )
        elif days < policy.min_retention_days:
            ctx.add(
                "LOG-03",
                name,
                f"日志源 {name} 留存 {days} 天，低于要求（≥{policy.min_retention_days} 天）",
                severity=Severity.MEDIUM,
            )

        # LOG-04 完整性保护
        ctx.mark("LOG-04")
        integrity, algo = _integrity_status(raw)
        if integrity in {"missing", "unknown"}:
            ctx.add(
                "LOG-04",
                name,
                f"日志源 {name} 未声明完整性保护配置，无法确认日志是否可防篡改",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif integrity == "none":
            ctx.add(
                "LOG-04",
                name,
                f"日志源 {name} 未启用完整性保护（{algo or 'none'}），存在被静默篡改风险",
                severity=Severity.MEDIUM,
            )
        elif integrity == "weak":
            ctx.add(
                "LOG-04",
                name,
                f"日志源 {name} 完整性保护算法过弱（{algo}），建议改用哈希链或数字签名",
                severity=Severity.MEDIUM,
            )

        # LOG-05 传输加密
        ctx.mark("LOG-05")
        transport, proto = _transport_status(raw)
        if transport == "plaintext":
            ctx.add(
                "LOG-05",
                name,
                f"日志源 {name} 以明文/未加密方式传输（{proto or '未声明协议'}）",
                severity=Severity.HIGH if sensitive else Severity.MEDIUM,
            )
        elif transport == "unknown":
            ctx.add(
                "LOG-05",
                name,
                f"日志源 {name} 已配置转发但未声明传输加密或协议（{proto or '未声明'}）",
                severity=Severity.LOW,
                needs_manual=True,
            )

        # LOG-06 存储加密
        ctx.mark("LOG-06")
        enc_status, enc_algo = _encryption_status(raw)
        if enc_status in {"missing", "unknown"}:
            ctx.add(
                "LOG-06",
                name,
                f"日志源 {name} 未声明存储加密配置，无法确认日志是否加密存储",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif enc_status == "no_algo":
            ctx.add(
                "LOG-06",
                name,
                f"日志源 {name} 已启用存储加密但未声明算法，无法确认强度",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif enc_status == "off":
            ctx.add(
                "LOG-06",
                name,
                f"日志源 {name} 存储未启用加密",
                severity=Severity.HIGH if sensitive else Severity.MEDIUM,
            )
        elif enc_status == "weak":
            ctx.add(
                "LOG-06",
                name,
                f"日志源 {name} 存储加密算法过弱（{enc_algo}）",
                severity=Severity.MEDIUM,
            )

        # LOG-07 访问控制
        ctx.mark("LOG-07")
        info = _access_info(raw)
        if info.get("invalid"):
            ctx.add(
                "LOG-07",
                name,
                f"日志源 {name} 的访问控制配置格式无法识别",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif not info.get("declared"):
            ctx.add(
                "LOG-07",
                name,
                f"日志源 {name} 未声明访问控制配置，无法确认查询/导出权限是否受控",
                severity=Severity.LOW,
                needs_manual=True,
            )
        else:
            if info.get("public") is True or info.get("anonymous") is True:
                ctx.add(
                    "LOG-07",
                    name,
                    f"日志源 {name} 对公网或匿名主体开放访问",
                    severity=Severity.HIGH,
                )
            if info.get("wildcard"):
                ctx.add(
                    "LOG-07",
                    name,
                    f"日志源 {name} 的访问主体包含通配或公开授权",
                    severity=Severity.HIGH,
                )
            if info.get("least_privilege") is False:
                ctx.add(
                    "LOG-07",
                    name,
                    f"日志源 {name} 未启用最小权限访问控制",
                    severity=Severity.MEDIUM,
                )

        # LOG-08 时间同步
        ctx.mark("LOG-08")
        sync, sync_declared = _time_sync_value(raw)
        if not sync_declared or sync is None:
            ctx.add(
                "LOG-08",
                name,
                f"日志源 {name} 未声明或无法解析时间同步配置，时间戳可信度待核实",
                severity=Severity.LOW,
                needs_manual=True,
            )
        elif sync is False:
            ctx.add(
                "LOG-08",
                name,
                f"日志源 {name} 未启用时间同步（NTP），日志时间戳不可信",
                severity=Severity.MEDIUM,
            )

    # LOG-02 日志源覆盖
    ctx.mark("LOG-02")
    for required in _CORE_TYPES:
        if required not in covered:
            ctx.add(
                "LOG-02",
                "日志源覆盖",
                f"缺少关键日志源类型：{required}（{_TYPE_LABEL.get(required, required)}）",
                severity=Severity.HIGH,
            )
    for optional in _EXTENDED_TYPES:
        if optional not in covered:
            ctx.add(
                "LOG-02",
                "日志源覆盖",
                f"缺少日志源类型：{optional}（{_TYPE_LABEL.get(optional, optional)}）",
                severity=Severity.MEDIUM,
            )


def _check_debug(sources: list[tuple[str, Mapping[str, Any]]], package: Mapping[str, Any], ctx: _Ctx, env: str) -> None:
    if env in _NON_PROD_ENVS:
        ctx.skip("LOG-13", "非生产环境（dev/test/local），跳过调试级别检查")
        return
    ctx.mark("LOG-13")
    global_debug, detail = _debug_level(package)
    if global_debug:
        ctx.add(
            "LOG-13",
            "全局日志配置",
            f"全局日志配置开启调试级别（{detail}），生产环境可能记录敏感上下文",
            severity=Severity.MEDIUM,
        )
    for name, raw in sources:
        debug, detail = _debug_level(raw)
        if debug:
            ctx.add(
                "LOG-13",
                name,
                f"日志源 {name} 开启调试级别（{detail}），生产环境可能记录敏感上下文",
                severity=Severity.MEDIUM,
            )


def _extract_samples(package: Mapping[str, Any], ctx: _Ctx) -> list[Any]:
    for key in ("samples", "events"):
        if key in package:
            raw = package.get(key)
            if raw is None:
                return []
            if not isinstance(raw, list):
                ctx.note(f"{key} 字段不是数组，已跳过")
                return []
            limit = ctx.policy.max_sample_events
            if len(raw) > limit:
                ctx.note(f"{key} 数量 {len(raw)} 超过上限 {limit}，仅分析前 {limit} 条")
                return list(raw[:limit])
            return list(raw)
    return []


def _check_samples(samples: list[Any], ctx: _Ctx) -> None:
    if not samples:
        for rule_id in ("LOG-09", "LOG-10", "LOG-11"):
            ctx.skip(rule_id, "未提供日志样本")
        return

    ctx.scanned["log_samples"] = len(samples)

    # LOG-09 敏感信息
    ctx.mark("LOG-09")
    counts, used = _scan_log_samples(samples)
    ctx.scanned["samples_scanned"] = used
    for kind in ("credential", "resident_id", "bank_card", "phone", "email"):
        hit = counts.get(kind, 0)
        if hit:
            ctx.add(
                "LOG-09",
                "日志样本",
                f"抽取 {used} 条日志样本，其中 {hit} 条含{_KIND_LABEL[kind]}（仅统计数量，未保存原值）",
                severity=_KIND_SEVERITY[kind],
            )

    # LOG-10 日志注入/控制字符
    ctx.mark("LOG-10")
    bad = 0
    for item in samples:
        if any(_CONTROL_RE.search(text) for text in _iter_strings(item)):
            bad += 1
    if bad:
        ctx.add(
            "LOG-10",
            "日志样本",
            f"{bad} 条日志样本含换行/控制字符（疑似日志注入或伪造）",
            severity=Severity.MEDIUM,
        )

    # LOG-11 关键审计字段
    ctx.mark("LOG-11")
    missing: Counter[str] = Counter()
    unstructured = 0
    structured = 0
    for item in samples:
        event = _as_event(item)
        if event is None:
            unstructured += 1
            continue
        structured += 1
        for label, aliases in _FIELD_ALIASES:
            if not any(alias in event and event[alias] not in (None, "", [], {}) for alias in aliases):
                missing[label] += 1
    ctx.scanned["structured_events"] = structured
    ctx.scanned["unstructured_samples"] = unstructured
    for label, _aliases in _FIELD_ALIASES:
        if missing.get(label):
            ctx.add(
                "LOG-11",
                "事件样本",
                f"{missing[label]} 条结构化事件缺少关键审计字段：{label}",
                severity=Severity.MEDIUM,
            )
    if unstructured:
        ctx.add(
            "LOG-11",
            "日志样本",
            f"{unstructured} 条日志样本为非结构化文本，无法校验关键审计字段（待核实）",
            severity=Severity.LOW,
            needs_manual=True,
        )


def _iter_alerts(raw_alerts: Any) -> list[Mapping[str, Any]]:
    items: list[Mapping[str, Any]] = []
    if isinstance(raw_alerts, Mapping):
        for key, value in raw_alerts.items():
            if isinstance(value, Mapping):
                item = dict(value)
                item.setdefault("name", str(key))
                items.append(item)
            else:
                items.append({"name": str(key), "enabled": value})
    elif isinstance(raw_alerts, (list, tuple)):
        for idx, value in enumerate(raw_alerts, 1):
            if isinstance(value, Mapping):
                items.append(value)
            else:
                items.append({"name": f"alert#{idx}", "enabled": value})
    return items


def _check_alerts(package: Mapping[str, Any], ctx: _Ctx) -> None:
    ctx.mark("LOG-12")
    raw = package.get("alerts")
    if raw is None or (isinstance(raw, (list, tuple, Mapping)) and len(raw) == 0):
        ctx.add("LOG-12", "告警配置", "未配置日志告警规则，异常日志无法及时触发响应", severity=Severity.MEDIUM)
        ctx.scanned["alerts"] = 0
        ctx.scanned["alerts_enabled"] = 0
        return
    if not isinstance(raw, (list, tuple, Mapping)):
        ctx.add(
            "LOG-12",
            "告警配置",
            "告警配置格式无法识别（非数组或对象）",
            severity=Severity.MEDIUM,
            needs_manual=True,
        )
        ctx.scanned["alerts"] = 0
        ctx.scanned["alerts_enabled"] = 0
        return
    items = _iter_alerts(raw)
    if not items:
        ctx.add("LOG-12", "告警配置", "未配置日志告警规则，异常日志无法及时触发响应", severity=Severity.MEDIUM)
        ctx.scanned["alerts"] = 0
        ctx.scanned["alerts_enabled"] = 0
        return
    enabled_count = 0
    for idx, alert in enumerate(items, 1):
        name = _clean(alert.get("name") or f"alert#{idx}", 80) or f"alert#{idx}"
        enabled = _flag(alert.get("enabled"))
        if enabled is None and isinstance(alert.get("status"), str):
            status = str(alert.get("status")).strip().lower()
            if status in _DISABLED_STATUS:
                enabled = False
            elif status in _ENABLED_STATUS:
                enabled = True
        if enabled is False:
            ctx.add("LOG-12", name, f"告警规则 {name} 未启用", severity=Severity.MEDIUM)
        else:
            enabled_count += 1
    ctx.scanned["alerts"] = len(items)
    ctx.scanned["alerts_enabled"] = enabled_count
    if enabled_count == 0:
        ctx.add("LOG-12", "告警配置", "没有启用中的日志告警规则", severity=Severity.MEDIUM)


def _management_audited(package: Mapping[str, Any]) -> tuple[bool | None, bool]:
    for key in ("log_management_audited", "admin_ops_logged", "audit_of_log_admin"):
        if key in package:
            return _flag(package.get(key)), True
    management = package.get("log_management")
    if isinstance(management, Mapping):
        for key in ("audited", "logged", "audit_enabled"):
            if key in management:
                return _flag(management.get(key)), True
    return None, False


def _check_management(package: Mapping[str, Any], samples: list[Any], ctx: _Ctx) -> None:
    ctx.mark("LOG-14")
    audited, declared = _management_audited(package)
    if not declared or audited is None:
        ctx.add(
            "LOG-14",
            "日志管理",
            "未声明日志管理操作（配置变更/删除/停采集）是否纳入审计，待核实",
            severity=Severity.LOW,
            needs_manual=True,
        )
    elif audited is False:
        ctx.add(
            "LOG-14",
            "日志管理",
            "日志管理操作（配置变更/删除/停采集）未纳入审计",
            severity=Severity.MEDIUM,
        )
    tamper = 0
    for item in samples:
        event = _as_event(item)
        if not isinstance(event, Mapping):
            continue
        action = _first_field(event, _ROLE_FIELDS["action"])
        result = _first_field(event, _ROLE_FIELDS["result"])
        if not isinstance(action, str):
            continue
        key = action.strip().lower().replace("-", "_").replace(" ", "_")
        if key not in _TAMPER_ACTIONS:
            continue
        if isinstance(result, bool):
            result_text = "true" if result else "false"
        elif result is None:
            result_text = ""
        else:
            result_text = str(result).strip().lower()
        if result_text in _SUCCESS_RESULTS:
            tamper += 1
    if tamper:
        ctx.add(
            "LOG-14",
            "事件样本",
            f"检测到 {tamper} 条日志清除/停采集类操作成功事件（疑似日志篡改或规避审计）",
            severity=Severity.HIGH,
        )


class LogAuditor:
    """日志安全审计引擎（确定性规则 + 可选台账留痕）。"""

    role = "log_auditor"

    def __init__(self, policy: LogAuditPolicy | None = None, now: Callable[[], datetime] | None = None):
        self.policy = policy or LogAuditPolicy()
        self._now = now or datetime.now

    def audit(
        self,
        package: Mapping[str, Any],
        *,
        subject: str | None = None,
        audit_id: str | None = None,
        ledger: Any = None,
        actor: str = "agent:log-auditor",
    ) -> AuditReport:
        if not isinstance(package, Mapping):
            raise AuditInputError("日志审计包必须为 JSON 对象")
        schema = package.get("schema")
        if schema is not None and schema != SCHEMA:
            raise AuditInputError("不支持的日志审计包 schema")
        moment = self._now()
        ctx = _Ctx(policy=self.policy)
        raw_notes = package.get("notes")
        if isinstance(raw_notes, list):
            for note in raw_notes[:20]:
                if isinstance(note, str) and note.strip():
                    ctx.note(note)

        env = _clean(package.get("environment") or package.get("env") or "production", 40).lower() or "production"

        default_retention = _as_int(package.get("retention_days"))
        if default_retention is None and isinstance(package.get("retention"), Mapping):
            retention = package.get("retention")
            default_retention = _as_int(retention.get("days", retention.get("retention_days")))
        ctx.default_retention = default_retention

        raw_sources = package.get("sources")
        if raw_sources is None:
            ctx.note("未提供 sources 字段")
            raw_sources = []
        elif not isinstance(raw_sources, list):
            ctx.note("sources 字段不是数组，已跳过")
            raw_sources = []
        valid: list[tuple[str, Mapping[str, Any]]] = []
        ignored = 0
        for idx, raw in enumerate(raw_sources):
            if not isinstance(raw, Mapping):
                ignored += 1
                continue
            name = _clean(raw.get("name") or raw.get("id") or f"source#{idx + 1}", 80) or f"source#{idx + 1}"
            valid.append((name, raw))
        if ignored:
            ctx.note(f"sources 中有 {ignored} 条非对象条目，已跳过")
        ctx.scanned["log_sources"] = len(valid)
        ctx.scanned["environment"] = env

        _check_sources(valid, ctx)
        _check_debug(valid, package, ctx, env)
        samples = _extract_samples(package, ctx)
        _check_samples(samples, ctx)
        _check_alerts(package, ctx)
        _check_management(package, samples, ctx)

        for rule_id in LOG_RULE_MAP:
            if rule_id not in ctx.rules_checked and rule_id not in ctx.skipped:
                ctx.skip(rule_id, "输入包未提供该规则所需的证据字段")

        reported_subject = _clean(subject or package.get("subject") or package.get("name") or "未命名日志系统", 160)
        report = AuditReport(
            audit_id=audit_id or new_audit_id(AuditDomain.LOG, moment),
            domain=AuditDomain.LOG,
            subject=reported_subject or "未命名日志系统",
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


def audit_log(package: Mapping[str, Any], **kwargs: Any) -> AuditReport:
    return LogAuditor().audit(package, **kwargs)


def load_package(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise AuditInputError(f"审计包无法读取（{exc.__class__.__name__}）") from exc
    if len(raw) > MAX_PACKAGE_BYTES:
        raise AuditInputError(f"审计包超过大小上限（{MAX_PACKAGE_BYTES} 字节）")
    try:
        text = raw.decode("utf-8")
        data = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuditInputError("审计包不是有效的 UTF-8 JSON") from exc
    if not isinstance(data, dict):
        raise AuditInputError("审计包必须为 JSON 对象")
    schema = data.get("schema")
    if schema is not None and schema != SCHEMA:
        raise AuditInputError("不支持的日志审计包 schema")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m menshen.logaudit", description="门神日志安全审计")
    parser.add_argument("--package", "-p", required=True, help="日志审计包（JSON）路径")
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
        report = LogAuditor().audit(package, subject=args.subject, ledger=ledger)
        md_path = write_report(report, args.out)
        json_path = write_json(report, args.out)
        if ledger is not None:
            ledger.close()
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            counts = report.counts
            print(f"审计编号 {report.audit_id} 结论 {report.verdict.value}（{report.verdict.label}）")
            print(
                f"发现 {counts['total']} 项：critical {counts['critical']} / high {counts['high']} / "
                f"medium {counts['medium']} / low {counts['low']}；待核实 {report.pending_verification} 项"
            )
            print(f"报告：{md_path}")
            print(f"JSON：{json_path}")
        return cli_exit_code(report)
    except AuditInputError as exc:
        print(f"输入错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
