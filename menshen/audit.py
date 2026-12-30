"""技术审计公共层：发现模型、结论定级、报告渲染、台账留痕与摘要校验。

四个审计域共用这套结构：
- network：网络安全审计（netaudit.py）
- data：数据安全审计（dataaudit.py）
- code：代码安全审计（codeaudit.py）
- log：日志安全审计（logaudit.py）

约定：
- 每条发现以确定性规则编号（NET-xx / DATA-xx / CODE-xx / LOG-xx）标识，带严重度、对象、
  说明、整改建议与证据引用；证据不足的条目标记 ``needs_manual=True``（报告显示「待核实」）。
- 事实字段只写规则编号、对象、说明与摘要，不写原始凭据/证件号/样本原文；
  台账写入前还会经 Ledger 统一 sanitize。
- 结论：存在 critical/high -> FAIL；仅存在 medium/low 或待核实 -> WARN；无发现 -> PASS。
- 报告固定 6 节，动态文本全部经 md_cell 转义，避免标题/表格注入。
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from .models import SEVERITY_RANK, Severity
from .roles.scribe import md_cell


class AuditDomain(str, Enum):
    NETWORK = "network"
    DATA = "data"
    CODE = "code"
    LOG = "log"


class AuditVerdict(str, Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"

    @property
    def label(self) -> str:
        return {"pass": "通过", "warn": "有风险需关注", "fail": "不通过"}[self.value]


class AuditInputError(ValueError):
    """审计输入不可用（路径不存在、JSON 非法、schema 不匹配等），消息不包含原文。"""


_DOMAIN_TITLE = {
    AuditDomain.NETWORK: "网络安全审计报告",
    AuditDomain.DATA: "数据安全审计报告",
    AuditDomain.CODE: "代码安全审计报告",
    AuditDomain.LOG: "日志安全审计报告",
}
_DOMAIN_LABEL = {
    AuditDomain.NETWORK: "network（网络安全）",
    AuditDomain.DATA: "data（数据安全）",
    AuditDomain.CODE: "code（代码安全）",
    AuditDomain.LOG: "log（日志安全）",
}
_DOMAIN_PREFIX = {
    AuditDomain.NETWORK: "NET",
    AuditDomain.DATA: "DATA",
    AuditDomain.CODE: "CODE",
    AuditDomain.LOG: "LOG",
}
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class AuditFinding:
    """一条审计发现。message/target 只包含规则生成的说明，不含原始敏感值。"""

    rule_id: str
    domain: AuditDomain
    category: str
    title: str
    severity: Severity
    target: str
    message: str
    remediation: str
    cwe: str = ""
    evidence_ref: str = ""
    needs_manual: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "domain": self.domain.value,
            "category": self.category,
            "title": self.title,
            "severity": self.severity.value,
            "target": self.target,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "evidence_ref": self.evidence_ref,
            "needs_manual": self.needs_manual,
        }


@dataclass
class AuditReport:
    audit_id: str
    domain: AuditDomain
    subject: str
    started_at: str
    finished_at: str = ""
    findings: list[AuditFinding] = field(default_factory=list)
    scanned: dict[str, Any] = field(default_factory=dict)
    rules_checked: list[str] = field(default_factory=list)
    skipped_rules: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    verdict: AuditVerdict = AuditVerdict.PASS
    digest: str = ""

    @property
    def counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": len(self.findings)}
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return counts

    @property
    def pending_verification(self) -> int:
        return sum(1 for finding in self.findings if finding.needs_manual)

    def to_dict(self, include_digest: bool = True) -> dict[str, Any]:
        body: dict[str, Any] = {
            "audit_id": self.audit_id,
            "domain": self.domain.value,
            "subject": self.subject,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "verdict": self.verdict.value,
            "counts": self.counts,
            "pending_verification": self.pending_verification,
            "findings": [finding.to_dict() for finding in self.findings],
            "scanned": self.scanned,
            "rules_checked": list(self.rules_checked),
            "skipped_rules": dict(self.skipped_rules),
            "notes": list(self.notes),
        }
        if include_digest:
            body["digest"] = self.digest
        return body


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def new_audit_id(domain: AuditDomain, now: datetime | None = None) -> str:
    moment = now or datetime.now()
    return f"{_DOMAIN_PREFIX[domain]}-{moment.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def compute_verdict(findings: list[AuditFinding]) -> AuditVerdict:
    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        return AuditVerdict.FAIL
    if findings:
        return AuditVerdict.WARN
    return AuditVerdict.PASS


def report_digest(report: AuditReport) -> str:
    body = json.dumps(report.to_dict(include_digest=False), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def finalize_report(report: AuditReport) -> AuditReport:
    """排序发现、计算结论与摘要；返回同一对象便于链式使用。"""
    report.findings.sort(
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            f.rule_id,
            f.target,
            f.message,
        )
    )
    report.verdict = compute_verdict(report.findings)
    report.rules_checked = sorted(dict.fromkeys(report.rules_checked))
    report.digest = report_digest(report)
    return report


def record_report(ledger: Any, report: AuditReport, actor: str = "auditor") -> dict[str, Any]:
    """把审计发现与结论写入同一哈希链台账。

    事件：
    - ``<PREFIX>_AUDIT_FINDING``：每条发现一条（rule_id/severity/target/message 等）；
    - ``<PREFIX>_AUDIT_COMPLETED``：一条汇总（verdict/计数/digest/规则覆盖/扫描统计）。
    台账不可写时异常向上抛出（无留痕即视为审计失败）。
    """
    prefix = _DOMAIN_PREFIX[report.domain]
    for finding in report.findings:
        ledger.append(
            report.audit_id,
            actor,
            f"{prefix}_AUDIT_FINDING",
            {"audit_id": report.audit_id, **finding.to_dict()},
        )
    summary = {
        "audit_id": report.audit_id,
        "domain": report.domain.value,
        "subject": report.subject,
        "verdict": report.verdict.value,
        "counts": report.counts,
        "pending_verification": report.pending_verification,
        "rules_checked": report.rules_checked,
        "skipped_rules": report.skipped_rules,
        "scanned": report.scanned,
        "digest": report.digest,
    }
    return ledger.append(report.audit_id, actor, f"{prefix}_AUDIT_COMPLETED", summary)


def _table_value(value: Any) -> str:
    if isinstance(value, bool):
        text = "是" if value else "否"
    elif value is None:
        text = "-"
    elif isinstance(value, (dict, list, tuple)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    else:
        text = str(value)
    return md_cell(text)


def render_report(report: AuditReport) -> str:
    """渲染固定 6 节的 Markdown 审计报告（所有动态字段经 md_cell 转义）。"""
    title = _DOMAIN_TITLE[report.domain]
    counts = report.counts
    lines: list[str] = []
    lines.append(f"# 门神 · {title}")
    lines.append("")
    lines.append("> 本报告由门神确定性规则引擎生成；标注「待核实」的条目表示证据不足或需人工确认，不得单独作为上线依据。")
    lines.append("")

    lines.append("## 1. 基本信息")
    lines.append("")
    lines.append("| 项目 | 内容 |")
    lines.append("|---|---|")
    rows = [
        ("审计编号", report.audit_id),
        ("审计域", _DOMAIN_LABEL[report.domain]),
        ("审计对象", report.subject),
        ("开始时间", report.started_at),
        ("完成时间", report.finished_at),
        ("审计结论", f"{report.verdict.value}（{report.verdict.label}）"),
        ("发现统计", f"critical {counts['critical']} / high {counts['high']} / medium {counts['medium']} / low {counts['low']}，共 {counts['total']} 项"),
        ("待核实", f"{report.pending_verification} 项"),
        ("报告摘要", f"sha256:{report.digest[:32]}…"),
    ]
    for key, value in rows:
        lines.append(f"| {key} | {_table_value(value)} |")
    lines.append("")

    lines.append("## 2. 审计结论")
    lines.append("")
    if report.verdict is AuditVerdict.PASS:
        lines.append("- 未发现规则命中，结论为通过。")
    elif report.verdict is AuditVerdict.WARN:
        lines.append("- 存在中低风险发现（或待核实条目），结论为有风险需关注，建议在窗口期内完成整改。")
    else:
        lines.append("- 存在高危或严重发现，结论为不通过，建议阻断上线并优先整改下列条目。")
    if report.pending_verification:
        lines.append(f"- 其中 {report.pending_verification} 项证据不足或需人工确认，已标注「待核实」，不得直接作为通过依据。")
    lines.append("")

    lines.append("## 3. 规则覆盖与扫描范围")
    lines.append("")
    if report.rules_checked:
        lines.append("- 已执行规则：" + "、".join(f"`{md_cell(rule)}`" for rule in report.rules_checked))
    else:
        lines.append("- 已执行规则：无")
    if report.skipped_rules:
        lines.append("- 未执行规则（证据缺失或类型不适用）：")
        for rule, reason in sorted(report.skipped_rules.items()):
            lines.append(f"  - `{md_cell(rule)}`：{md_cell(reason)}")
    if report.scanned:
        lines.append("- 扫描统计：")
        for key, value in sorted(report.scanned.items()):
            lines.append(f"  - {md_cell(key)}：{_table_value(value)}")
    if report.notes:
        lines.append("- 补充说明：")
        for note in report.notes:
            lines.append(f"  - {md_cell(note)}")
    lines.append("")

    lines.append("## 4. 发现汇总")
    lines.append("")
    if not report.findings:
        lines.append("未发现规则命中。")
    else:
        lines.append("| # | 规则 | 严重度 | 标题 | 对象 | 待核实 |")
        lines.append("|---|---|---|---|---|---|")
        for idx, finding in enumerate(report.findings, 1):
            lines.append(
                "| {idx} | {rule} | {sev} | {title} | {target} | {manual} |".format(
                    idx=idx,
                    rule=md_cell(finding.rule_id),
                    sev=md_cell(finding.severity.value),
                    title=md_cell(finding.title),
                    target=md_cell(finding.target),
                    manual="是" if finding.needs_manual else "否",
                )
            )
    lines.append("")

    lines.append("## 5. 发现明细")
    lines.append("")
    if not report.findings:
        lines.append("无。")
    else:
        for idx, finding in enumerate(report.findings, 1):
            lines.append(f"### 5.{idx} [{md_cell(finding.rule_id)}] {md_cell(finding.title)}（{md_cell(finding.severity.value)}）")
            lines.append("")
            lines.append(f"- 对象：{md_cell(finding.target)}")
            lines.append(f"- 说明：{md_cell(finding.message)}")
            lines.append(f"- 整改建议：{md_cell(finding.remediation)}")
            if finding.cwe:
                lines.append(f"- CWE：{md_cell(finding.cwe)}")
            if finding.evidence_ref:
                lines.append(f"- 证据引用：{md_cell(finding.evidence_ref)}")
            lines.append("- 核实状态：" + ("待核实（证据不足或需人工确认）" if finding.needs_manual else "确定性规则命中"))
            lines.append("")

    lines.append("## 6. 证据与边界")
    lines.append("")
    lines.append("- 本报告基于送审证据包或静态文件内容生成，不执行目标代码，不主动扫描网络。")
    lines.append("- 规则为确定性检查，存在漏报与误报可能，关键结论需人工复核。")
    lines.append("- 标注「待核实」的条目缺少充分证据，结论仅作线索。")
    lines.append("- 报告与台账不包含原始凭据、证件号、电话号码等敏感值；动态文本已转义与脱敏。")
    lines.append(f"- 台账事件以审计编号 `{md_cell(report.audit_id)}` 关联，摘要见第 1 节。")
    lines.append("")
    return "\n".join(lines)


def safe_audit_filename(audit_id: str) -> str:
    cleaned = SAFE_NAME_RE.sub("_", audit_id).strip("._") or "audit"
    return cleaned[:120]


def write_report(report: AuditReport, out_dir: str | Path) -> Path:
    """写出 Markdown 报告，返回路径。"""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{safe_audit_filename(report.audit_id)}.md"
    path.write_text(render_report(report), encoding="utf-8")
    return path


def write_json(report: AuditReport, out_dir: str | Path) -> Path:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{safe_audit_filename(report.audit_id)}.json"
    path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def cli_exit_code(report: AuditReport) -> int:
    """CLI 退出码：PASS=0，WARN=0（需关注），FAIL=1。"""
    return 1 if report.verdict is AuditVerdict.FAIL else 0
