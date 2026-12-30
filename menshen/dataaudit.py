"""数据安全审计：对数据资产清单、保护配置与样本做确定性检查（dataaudit.py）。

输入是“数据审计包”（JSON 对象），不执行目标代码、不主动连接数据源。检查 14 条规则：

    DATA-01 数据分类分级缺失                 DATA-08 跨境传输缺少合规评估
    DATA-02 数据责任主体（owner）缺失         DATA-09 测试/分析使用未脱敏个人信息
    DATA-03 静态存储未加密或弱加密            DATA-10 导出与对外共享管控不足
    DATA-04 传输未加密或 TLS 版本过旧         DATA-11 删除/销毁机制缺失或未验证
    DATA-05 访问控制过宽（公开/匿名/通配）    DATA-12 访问日志与留存不足
    DATA-06 留存期限未定义或超限              DATA-13 数据样本检出个人信息/凭据（仅计数）
    DATA-07 备份缺失/未加密/未演练            DATA-14 样本含个人信息但未标注

约定：
- 缺少关键证据字段时输出低/中级别且 ``needs_manual=True`` 的「待核实」条目；
- 样本扫描只返回敏感信息类别与条数，不写入原始样本、证件号、手机号或凭据；
- 发现文本只包含数据集编号、配置项与固定说明，报告渲染前再经 md_cell 转义。

CLI：
    python -m menshen.dataaudit --package data.json [--ledger out/audit/audit.db] [--out out/audit] [--json]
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
from datetime import date, datetime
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
from .policy import MIN_LOG_RETENTION_DAYS, TRANSFER_MECHANISMS
from .redact import BANK_CARD_RE, EMAIL_RE, ID_CARD_RE, PHONE_RE, SECRET_RE

SCHEMA = "menshen.data_audit/v1"
MAX_PACKAGE_BYTES = 8 * 1024 * 1024
_LABEL_LIMIT = 120
_WEAK_ALGOS = frozenset({"none", "plain", "base64", "des", "3des", "rc4", "md5", "xor"})
_WEAK_TLS = frozenset({"sslv2", "sslv3", "ssl2", "ssl3", "tlsv1", "tls1", "tlsv1.0", "tls1.0", "tlsv1.1", "tls1.1", "tls1_0", "tls1_1"})
_REQUESTABLE = {"public", "anonymous", "*"}

_DATA_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "DATA-01",
        "classification",
        "数据分类分级缺失",
        "按组织数据分类分级标准标注密级（public/internal/confidential/sensitive）并同步元数据。",
        "",
    ),
    (
        "DATA-02",
        "ownership",
        "数据责任主体缺失",
        "为数据资产指定责任部门/数据 owner，并在资产台账中登记。",
        "",
    ),
    (
        "DATA-03",
        "encryption_at_rest",
        "静态存储加密不足",
        "启用 AES-256 等强加密，密钥由 KMS 托管并定期轮换，禁止使用 DES/3DES/RC4 等弱算法。",
        "CWE-311",
    ),
    (
        "DATA-04",
        "encryption_in_transit",
        "传输加密不足",
        "全链路启用 TLS1.2+，禁用明文传输与旧版 TLS，并校验服务端证书。",
        "CWE-319",
    ),
    (
        "DATA-05",
        "access_control",
        "访问控制过宽",
        "关闭公开/匿名访问与通配授权，按最小权限配置访问主体并启用授权复核。",
        "CWE-284",
    ),
    (
        "DATA-06",
        "retention",
        "留存期限未定义或超限",
        "设置明确留存期限与到期清理策略，留存时长不得超过业务必要期限与法定上限。",
        "CWE-359",
    ),
    (
        "DATA-07",
        "backup",
        "备份与恢复不足",
        "开启定期备份并加密存储，至少每 180 天完成一次恢复演练并留存记录。",
        "CWE-693",
    ),
    (
        "DATA-08",
        "cross_border",
        "跨境传输缺少合规评估",
        "跨境传输前完成安全评估、标准合同备案或认证等合规机制，并留存评估结论。",
        "CWE-359",
    ),
    (
        "DATA-09",
        "masking",
        "测试/分析使用未脱敏数据",
        "测试、开发与分析环境使用脱敏数据，个人信息不得以明文副本流转到非生产环境。",
        "CWE-200",
    ),
    (
        "DATA-10",
        "export_sharing",
        "导出与对外共享管控不足",
        "数据导出与外部分享实施审批、审计留痕并签署共享协议/安全评估。",
        "CWE-200",
    ),
    (
        "DATA-11",
        "deletion",
        "删除/销毁机制缺失或未验证",
        "定义数据删除/销毁流程与时限，验证删除在备份、副本与第三方侧同步生效。",
        "CWE-212",
    ),
    (
        "DATA-12",
        "access_logging",
        "访问日志与留存不足",
        "开启数据访问审计日志，留存不少于 180 天并接入异常访问监测。",
        "CWE-778",
    ),
    (
        "DATA-13",
        "sample_content",
        "数据样本含敏感信息",
        "对样本中的个人信息与凭据进行脱敏或删除，禁止真实敏感数据进入测试/审计样本。",
        "CWE-200",
    ),
    (
        "DATA-14",
        "personal_data_label",
        "个人信息未标注",
        "样本检出个人信息时必须在资产元数据中标注 contains_personal_data=true 并纳入个保管理。",
        "CWE-359",
    ),
)
DATA_RULE_MAP = {rule[0]: rule for rule in _DATA_RULES}

_DOWNGRADE = {Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW, Severity.LOW: Severity.LOW}


@dataclass(frozen=True)
class DataAuditPolicy:
    """数据审计阈值策略（非法取值直接 ValueError）。"""

    max_retention_days: int = 730
    min_log_retention_days: int = MIN_LOG_RETENTION_DAYS
    backup_test_max_age_days: int = 180

    def __post_init__(self) -> None:
        for name in ("max_retention_days", "min_log_retention_days", "backup_test_max_age_days"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} 必须为正整数")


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


@dataclass
class _Ctx:
    today: date
    policy: DataAuditPolicy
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
        _, category, title, remediation, default_cwe = DATA_RULE_MAP[rule_id]
        self.findings.append(
            AuditFinding(
                rule_id=rule_id,
                domain=AuditDomain.DATA,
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


def _scan_samples(samples: Any) -> tuple[Counter[str], int]:
    """只统计敏感信息类别与命中样本数，不保留任何原文。"""
    counts: Counter[str] = Counter()
    if not isinstance(samples, list):
        return counts, 0
    used = 0
    for sample in samples:
        if not isinstance(sample, str) or not sample:
            continue
        used += 1
        if ID_CARD_RE.search(sample):
            counts["resident_id"] += 1
        if BANK_CARD_RE.search(sample):
            counts["bank_card"] += 1
        if PHONE_RE.search(sample):
            counts["phone"] += 1
        if EMAIL_RE.search(sample):
            counts["email"] += 1
        if SECRET_RE.search(sample):
            counts["credential"] += 1
    return counts, used


_KIND_LABEL = {
    "resident_id": "公民身份号码",
    "bank_card": "银行卡号",
    "phone": "移动电话号码",
    "email": "邮箱地址",
    "credential": "密钥/口令",
}
_PII_KINDS = ("resident_id", "bank_card", "phone", "email")


def _check_dataset(dataset_id: str, raw: Mapping[str, Any], ctx: _Ctx) -> None:
    for rule_id in ("DATA-01", "DATA-02", "DATA-03", "DATA-04", "DATA-05", "DATA-06", "DATA-07", "DATA-09", "DATA-10", "DATA-11", "DATA-12", "DATA-13", "DATA-14"):
        ctx.mark(rule_id)
    if "cross_border" in raw:
        ctx.mark("DATA-08")

    sample_counts, used_samples = _scan_samples(raw.get("samples"))
    if used_samples:
        ctx.scanned["samples"] = ctx.scanned.get("samples", 0) + used_samples
    pii_detected = any(sample_counts.get(kind, 0) > 0 for kind in _PII_KINDS)
    personal = raw.get("contains_personal_data") is True or pii_detected
    classification = _clean(raw.get("classification")).lower()
    sensitive_class = classification in {"confidential", "restricted", "sensitive", "secret", "机密", "敏感", "受限"}
    high_context = personal or sensitive_class

    # DATA-01 分类分级
    if not classification or classification in {"unknown", "none", "unclassified", "未分类", "-"}:
        ctx.add(
            "DATA-01",
            dataset_id,
            "数据资产缺少分类分级标注（classification）",
            severity=Severity.HIGH if high_context else Severity.MEDIUM,
            evidence_ref=f"datasets[{dataset_id}].classification",
        )

    # DATA-02 责任主体
    owner = _clean(raw.get("owner")).lower()
    if owner in {"", "unknown", "none", "n/a", "-", "未知", "待补充"}:
        ctx.add(
            "DATA-02",
            dataset_id,
            "数据资产缺少责任主体（owner）",
            severity=Severity.MEDIUM if high_context else Severity.LOW,
            evidence_ref=f"datasets[{dataset_id}].owner",
        )

    # DATA-03 静态加密
    at_rest = raw.get("encryption_at_rest")
    if at_rest is None:
        ctx.add(
            "DATA-03",
            dataset_id,
            "未提供静态存储加密配置，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].encryption_at_rest",
        )
    else:
        if isinstance(at_rest, bool):
            at_rest = {"enabled": at_rest}
        if not isinstance(at_rest, Mapping):
            ctx.add(
                "DATA-03",
                dataset_id,
                "静态加密配置格式无法识别，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].encryption_at_rest",
            )
        else:
            enabled = _flag(at_rest.get("enabled"))
            if enabled is False:
                ctx.add(
                    "DATA-03",
                    dataset_id,
                    "未启用静态存储加密（encryption_at_rest.enabled=false）",
                    severity=Severity.HIGH if high_context else Severity.MEDIUM,
                    evidence_ref=f"datasets[{dataset_id}].encryption_at_rest",
                )
            elif enabled is None:
                ctx.add(
                    "DATA-03",
                    dataset_id,
                    "未声明是否启用静态存储加密，待核实",
                    severity=Severity.MEDIUM,
                    needs_manual=True,
                    evidence_ref=f"datasets[{dataset_id}].encryption_at_rest",
                )
            else:
                algorithm = _clean(at_rest.get("algorithm")).lower()
                if not algorithm:
                    ctx.add(
                        "DATA-03",
                        dataset_id,
                        "未提供静态加密算法，待核实",
                        severity=Severity.LOW,
                        needs_manual=True,
                        evidence_ref=f"datasets[{dataset_id}].encryption_at_rest.algorithm",
                    )
                elif algorithm in _WEAK_ALGOS or algorithm.startswith("des"):
                    ctx.add(
                        "DATA-03",
                        dataset_id,
                        f"静态存储使用弱加密算法（{algorithm}）",
                        severity=Severity.HIGH if high_context else Severity.MEDIUM,
                        evidence_ref=f"datasets[{dataset_id}].encryption_at_rest.algorithm",
                    )
                if at_rest.get("key_managed") is False:
                    ctx.add(
                        "DATA-03",
                        dataset_id,
                        "静态加密密钥未纳入密钥管理（key_managed=false）",
                        severity=Severity.MEDIUM,
                        evidence_ref=f"datasets[{dataset_id}].encryption_at_rest.key_managed",
                    )

    # DATA-04 传输加密
    in_transit = raw.get("encryption_in_transit")
    if in_transit is None:
        ctx.add(
            "DATA-04",
            dataset_id,
            "未提供传输加密配置，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].encryption_in_transit",
        )
    else:
        if isinstance(in_transit, bool):
            in_transit = {"enabled": in_transit}
        if not isinstance(in_transit, Mapping):
            ctx.add(
                "DATA-04",
                dataset_id,
                "传输加密配置格式无法识别，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].encryption_in_transit",
            )
        else:
            enabled = _flag(in_transit.get("enabled"))
            if enabled is False:
                ctx.add(
                    "DATA-04",
                    dataset_id,
                    "未启用传输加密（encryption_in_transit.enabled=false）",
                    severity=Severity.HIGH if high_context else Severity.MEDIUM,
                    evidence_ref=f"datasets[{dataset_id}].encryption_in_transit",
                )
            elif enabled is None:
                ctx.add(
                    "DATA-04",
                    dataset_id,
                    "未声明是否启用传输加密，待核实",
                    severity=Severity.MEDIUM,
                    needs_manual=True,
                    evidence_ref=f"datasets[{dataset_id}].encryption_in_transit",
                )
            version = _clean(in_transit.get("tls_version")).lower()
            if version and version in _WEAK_TLS:
                ctx.add(
                    "DATA-04",
                    dataset_id,
                    f"传输使用过旧 TLS 版本（{version}）",
                    severity=Severity.HIGH,
                    evidence_ref=f"datasets[{dataset_id}].encryption_in_transit.tls_version",
                )

    # DATA-05 访问控制
    access = raw.get("access")
    if access is None:
        ctx.add(
            "DATA-05",
            dataset_id,
            "未提供访问控制配置，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].access",
        )
    elif not isinstance(access, Mapping):
        ctx.add(
            "DATA-05",
            dataset_id,
            "访问控制配置格式无法识别，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].access",
        )
    else:
        issues: list[tuple[Severity, str]] = []
        principals = access.get("principals")
        if isinstance(principals, str):
            principals = [principals]
        principal_list = [str(item).strip().lower() for item in principals] if isinstance(principals, (list, tuple)) else []
        if access.get("public") is True:
            issues.append((Severity.CRITICAL if high_context else Severity.HIGH, "数据资产对外公开（access.public=true）"))
        if access.get("anonymous") is True:
            issues.append((Severity.HIGH, "允许匿名访问（access.anonymous=true）"))
        if access.get("wildcard") is True or any(item in _REQUESTABLE for item in principal_list):
            issues.append((Severity.HIGH, "访问主体包含通配或匿名主体（* / all / 0.0.0.0/0）"))
        if access.get("least_privilege") is False:
            issues.append((Severity.MEDIUM, "未按最小权限配置访问（least_privilege=false）"))
        if issues:
            order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
            severity = sorted((sev for sev, _ in issues), key=lambda item: order[item])[0]
            ctx.add(
                "DATA-05",
                dataset_id,
                "访问控制问题：" + "；".join(text for _, text in issues),
                severity=severity,
                evidence_ref=f"datasets[{dataset_id}].access",
            )

    # DATA-06 留存期限
    retention = raw.get("retention_days")
    limit = _as_int(raw.get("max_retention_days"))
    if limit is None or limit <= 0:
        limit = ctx.policy.max_retention_days
    if retention is None:
        ctx.add(
            "DATA-06",
            dataset_id,
            "未设置数据留存期限（retention_days）",
            severity=Severity.MEDIUM,
            evidence_ref=f"datasets[{dataset_id}].retention_days",
        )
    else:
        days = _as_int(retention)
        if days is None or days <= 0:
            ctx.add(
                "DATA-06",
                dataset_id,
                "留存期限格式非法或小于等于 0，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].retention_days",
            )
        elif days > limit:
            ctx.add(
                "DATA-06",
                dataset_id,
                f"留存期限 {days} 天超过上限 {limit} 天",
                severity=Severity.MEDIUM,
                evidence_ref=f"datasets[{dataset_id}].retention_days",
            )

    # DATA-07 备份
    backup = raw.get("backup")
    if backup is None:
        ctx.add(
            "DATA-07",
            dataset_id,
            "未提供备份配置，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].backup",
        )
    else:
        if isinstance(backup, bool):
            backup = {"enabled": backup}
        if not isinstance(backup, Mapping):
            ctx.add(
                "DATA-07",
                dataset_id,
                "备份配置格式无法识别，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].backup",
            )
        else:
            enabled = _flag(backup.get("enabled"))
            if enabled is False:
                ctx.add(
                    "DATA-07",
                    dataset_id,
                    "未启用数据备份（backup.enabled=false）",
                    severity=Severity.HIGH if high_context else Severity.MEDIUM,
                    evidence_ref=f"datasets[{dataset_id}].backup.enabled",
                )
            elif enabled is True:
                if backup.get("encrypted") is False:
                    ctx.add(
                        "DATA-07",
                        dataset_id,
                        "备份未加密存储（backup.encrypted=false）",
                        severity=Severity.MEDIUM,
                        evidence_ref=f"datasets[{dataset_id}].backup.encrypted",
                    )
                tested = backup.get("tested", backup.get("last_restore_test"))
                if tested is None or tested == "":
                    ctx.add(
                        "DATA-07",
                        dataset_id,
                        "未提供备份恢复演练记录，待核实",
                        severity=Severity.LOW,
                        needs_manual=True,
                        evidence_ref=f"datasets[{dataset_id}].backup.tested",
                    )
                elif tested is False:
                    ctx.add(
                        "DATA-07",
                        dataset_id,
                        "备份恢复演练未执行或未通过",
                        severity=Severity.MEDIUM,
                        evidence_ref=f"datasets[{dataset_id}].backup.tested",
                    )
                elif tested is not True:
                    tested_date = _parse_date(tested)
                    if tested_date is None:
                        ctx.add(
                            "DATA-07",
                            dataset_id,
                            "备份恢复演练日期格式无法识别，待核实",
                            severity=Severity.LOW,
                            needs_manual=True,
                            evidence_ref=f"datasets[{dataset_id}].backup.tested",
                        )
                    elif (ctx.today - tested_date).days > ctx.policy.backup_test_max_age_days:
                        ctx.add(
                            "DATA-07",
                            dataset_id,
                            f"备份恢复演练超过 {ctx.policy.backup_test_max_age_days} 天未执行（上次 {tested_date.isoformat()}）",
                            severity=Severity.MEDIUM,
                            evidence_ref=f"datasets[{dataset_id}].backup.tested",
                        )
            else:
                ctx.add(
                    "DATA-07",
                    dataset_id,
                    "未声明是否启用备份，待核实",
                    severity=Severity.MEDIUM,
                    needs_manual=True,
                    evidence_ref=f"datasets[{dataset_id}].backup",
                )

    # DATA-08 跨境传输
    cross_border = raw.get("cross_border")
    if cross_border not in (None, False):
        if cross_border is True:
            cross_border = {"enabled": True}
        if isinstance(cross_border, Mapping) and _flag(cross_border.get("enabled", True)) is not False:
            assessment = _clean(cross_border.get("assessment") or cross_border.get("mechanism")).lower()
            if assessment not in TRANSFER_MECHANISMS:
                shown = f"当前为 {assessment}" if assessment else "未提供"
                ctx.add(
                    "DATA-08",
                    dataset_id,
                    f"跨境传输缺少合规评估机制（{shown}；需为 security_assessment/standard_contract/certification 之一）",
                    severity=Severity.HIGH,
                    evidence_ref=f"datasets[{dataset_id}].cross_border.assessment",
                )
        elif not isinstance(cross_border, Mapping):
            ctx.add(
                "DATA-08",
                dataset_id,
                "跨境传输配置格式无法识别，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].cross_border",
            )

    # DATA-09 测试/分析使用未脱敏个人信息
    if high_context and raw.get("nonprod_use") is True:
        masking_value = raw.get("masking", raw.get("masking_enabled"))
        masking = _flag(masking_value)
        if masking is not True:
            detail = "未声明 masking" if masking is None else "masking=false"
            ctx.add(
                "DATA-09",
                dataset_id,
                f"个人信息用于测试/分析环境但未脱敏（{detail}）",
                severity=Severity.HIGH,
                evidence_ref=f"datasets[{dataset_id}].nonprod_use",
            )

    # DATA-10 导出与对外共享
    export = raw.get("export")
    if export is not None and export is not False:
        if export is True:
            export = {"enabled": True}
        if isinstance(export, Mapping) and _flag(export.get("enabled", True)) is not False:
            if export.get("approval") is not True:
                ctx.add(
                    "DATA-10",
                    dataset_id,
                    "数据导出缺少审批控制（export.approval 未启用）",
                    severity=Severity.MEDIUM,
                    evidence_ref=f"datasets[{dataset_id}].export.approval",
                )
            if export.get("audit") is not True:
                ctx.add(
                    "DATA-10",
                    dataset_id,
                    "数据导出缺少审计留痕（export.audit 未启用）",
                    severity=Severity.MEDIUM,
                    evidence_ref=f"datasets[{dataset_id}].export.audit",
                )
        elif not isinstance(export, Mapping):
            ctx.add(
                "DATA-10",
                dataset_id,
                "导出配置格式无法识别，待核实",
                severity=Severity.LOW,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].export",
            )
    if raw.get("shared_external") is True and raw.get("sharing_agreement") is not True:
        ctx.add(
            "DATA-10",
            dataset_id,
            "数据对外共享但未提供共享协议/安全评估（sharing_agreement 未启用）",
            severity=Severity.HIGH,
            evidence_ref=f"datasets[{dataset_id}].shared_external",
        )

    # DATA-11 删除/销毁
    deletion = raw.get("deletion")
    if deletion is None:
        ctx.add(
            "DATA-11",
            dataset_id,
            "未定义数据删除/销毁机制",
            severity=Severity.MEDIUM,
            evidence_ref=f"datasets[{dataset_id}].deletion",
        )
    else:
        if isinstance(deletion, bool):
            deletion = {"enabled": deletion}
        if not isinstance(deletion, Mapping):
            ctx.add(
                "DATA-11",
                dataset_id,
                "删除机制配置格式无法识别，待核实",
                severity=Severity.MEDIUM,
                needs_manual=True,
                evidence_ref=f"datasets[{dataset_id}].deletion",
            )
        else:
            enabled = _flag(deletion.get("enabled"))
            if enabled is False:
                ctx.add(
                    "DATA-11",
                    dataset_id,
                    "删除/销毁机制未启用（deletion.enabled=false）",
                    severity=Severity.MEDIUM,
                    evidence_ref=f"datasets[{dataset_id}].deletion.enabled",
                )
            elif enabled is True:
                if deletion.get("verified") is not True:
                    ctx.add(
                        "DATA-11",
                        dataset_id,
                        "删除/销毁机制未经验证（deletion.verified 未启用）",
                        severity=Severity.MEDIUM,
                        evidence_ref=f"datasets[{dataset_id}].deletion.verified",
                    )
                sla = _as_int(deletion.get("sla_days"))
                if sla is None or sla <= 0:
                    ctx.add(
                        "DATA-11",
                        dataset_id,
                        "未定义有效的删除时限（sla_days），待核实",
                        severity=Severity.LOW,
                        needs_manual=True,
                        evidence_ref=f"datasets[{dataset_id}].deletion.sla_days",
                    )
            else:
                ctx.add(
                    "DATA-11",
                    dataset_id,
                    "未声明是否启用删除/销毁机制，待核实",
                    severity=Severity.MEDIUM,
                    needs_manual=True,
                    evidence_ref=f"datasets[{dataset_id}].deletion",
                )

    # DATA-12 访问日志
    access_log = raw.get("access_log")
    if access_log is None:
        ctx.add(
            "DATA-12",
            dataset_id,
            "未提供访问日志配置，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].access_log",
        )
    elif not isinstance(access_log, Mapping):
        ctx.add(
            "DATA-12",
            dataset_id,
            "访问日志配置格式无法识别，待核实",
            severity=Severity.MEDIUM,
            needs_manual=True,
            evidence_ref=f"datasets[{dataset_id}].access_log",
        )
    else:
        enabled = _flag(access_log.get("enabled", True))
        if enabled is False:
            ctx.add(
                "DATA-12",
                dataset_id,
                "未开启数据访问日志（access_log.enabled=false）",
                severity=Severity.MEDIUM,
                evidence_ref=f"datasets[{dataset_id}].access_log.enabled",
            )
        else:
            if "retention_days" not in access_log:
                ctx.add(
                    "DATA-12",
                    dataset_id,
                    "未提供访问日志留存天数，待核实",
                    severity=Severity.LOW,
                    needs_manual=True,
                    evidence_ref=f"datasets[{dataset_id}].access_log.retention_days",
                )
            else:
                days = _as_int(access_log.get("retention_days"))
                if days is None:
                    ctx.add(
                        "DATA-12",
                        dataset_id,
                        "访问日志留存天数格式无法识别，待核实",
                        severity=Severity.LOW,
                        needs_manual=True,
                        evidence_ref=f"datasets[{dataset_id}].access_log.retention_days",
                    )
                elif days < ctx.policy.min_log_retention_days:
                    ctx.add(
                        "DATA-12",
                        dataset_id,
                        f"访问日志留存 {days} 天，少于基线 {ctx.policy.min_log_retention_days} 天",
                        severity=Severity.MEDIUM,
                        evidence_ref=f"datasets[{dataset_id}].access_log.retention_days",
                    )

    # DATA-13 / DATA-14 样本内容
    if used_samples:
        if sample_counts:
            detail = "、".join(f"{_KIND_LABEL[kind]} {count} 条" for kind, count in sorted(sample_counts.items()))
            severe_kinds = ("credential", "resident_id", "bank_card")
            severity = Severity.HIGH if any(sample_counts.get(kind, 0) for kind in severe_kinds) else Severity.MEDIUM
            ctx.add(
                "DATA-13",
                dataset_id,
                f"数据样本中检出敏感信息：{detail}（仅统计数量，未保存原值）",
                severity=severity,
                evidence_ref=f"datasets[{dataset_id}].samples",
            )
        if pii_detected and raw.get("contains_personal_data") is not True:
            ctx.add(
                "DATA-14",
                dataset_id,
                "样本中检出个人信息，但未标注 contains_personal_data=true",
                severity=Severity.HIGH,
                evidence_ref=f"datasets[{dataset_id}].contains_personal_data",
            )


class DataAuditor:
    """数据安全审计引擎（确定性规则 + 可选台账留痕）。"""

    role = "data_auditor"

    def __init__(self, policy: DataAuditPolicy | None = None, now: Callable[[], datetime] | None = None):
        self.policy = policy or DataAuditPolicy()
        self._now = now or datetime.now

    def audit(
        self,
        package: Mapping[str, Any],
        *,
        subject: str | None = None,
        audit_id: str | None = None,
        ledger: Any = None,
        actor: str = "agent:data-auditor",
    ) -> AuditReport:
        if not isinstance(package, Mapping):
            raise AuditInputError("数据审计包必须为 JSON 对象")
        schema = package.get("schema")
        if schema is not None and schema != SCHEMA:
            raise AuditInputError("不支持的数据审计包 schema")
        moment = self._now()
        ctx = _Ctx(today=moment.date(), policy=self.policy)
        raw_notes = package.get("notes")
        if isinstance(raw_notes, list):
            for note in raw_notes[:20]:
                if isinstance(note, str) and note.strip():
                    ctx.note(note)
        datasets = package.get("datasets")
        if datasets is None:
            ctx.note("未提供 datasets 字段")
            datasets = []
        elif not isinstance(datasets, list):
            ctx.note("datasets 字段不是数组，已跳过")
            datasets = []
        valid: list[tuple[str, Mapping[str, Any]]] = []
        ignored = 0
        for idx, raw in enumerate(datasets):
            if not isinstance(raw, Mapping):
                ignored += 1
                continue
            dataset_id = _clean(raw.get("id") or raw.get("name") or f"dataset#{idx + 1}", 80) or f"dataset#{idx + 1}"
            valid.append((dataset_id, raw))
        if ignored:
            ctx.note(f"datasets 中有 {ignored} 条非对象条目，已跳过")
        ctx.scanned["datasets"] = len(valid)
        for dataset_id, raw in valid:
            _check_dataset(dataset_id, raw, ctx)
        if not valid:
            for rule_id in DATA_RULE_MAP:
                ctx.skip(rule_id, "未提供数据资产条目")
        for rule_id in DATA_RULE_MAP:
            if rule_id not in ctx.rules_checked and rule_id not in ctx.skipped:
                if rule_id == "DATA-08":
                    ctx.skip(rule_id, "未声明跨境传输（按无跨境传输处理）")
                else:
                    ctx.skip(rule_id, "输入包未提供该规则所需的证据字段")
        reported_subject = _clean(subject or package.get("subject") or package.get("name") or "未命名数据资产组", 160)
        report = AuditReport(
            audit_id=audit_id or new_audit_id(AuditDomain.DATA, moment),
            domain=AuditDomain.DATA,
            subject=reported_subject or "未命名数据资产组",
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


def audit_data(package: Mapping[str, Any], **kwargs: Any) -> AuditReport:
    return DataAuditor().audit(package, **kwargs)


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
        raise AuditInputError("不支持的数据审计包 schema")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m menshen.dataaudit", description="门神数据安全审计")
    parser.add_argument("--package", "-p", required=True, help="数据审计包（JSON）路径")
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
        report = DataAuditor().audit(package, subject=args.subject, ledger=ledger)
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
