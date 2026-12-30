"""书吏：把审计单与事件链写成只读审计报告。只写不改，不参与判定。

整改：
- R-MS-04：所有动态文本经 md_cell 规范化（折叠换行、转义表格分隔符/HTML/标题等结构字符、
  截断），不可信文本无法改变报告章节结构；章节集合固定。
- R-MS-06：规则事实与模型意见分栏；模型意见带固定“模型生成·未核实”标注与警示；
  审批视图默认折叠模型文本，独立展示证据摘要（摘要值/来源/长度）。
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..models import AuditCase
from ..policy import CLAUSES
from ..redact import redact_text as _clean

CELL_LIMIT = 500
_MD_ESCAPE = re.compile(r"([\\`*{}\[\]()#+!|~])|(?<!\w)_(?!\w)")


def _md_sub(match: re.Match[str]) -> str:
    return "\\" + (match.group(1) or match.group(0))

REPORT_SECTIONS = (
    "## 基本信息",
    "## 证据清单",
    "## 规则引擎事实（确定性）",
    "## 模型意见（未核实，仅作线索）",
    "## 被丢弃的模型输出（引用校验未通过）",
    "## 审批记录",
    "## 备注",
    "## 事件时间线（哈希链见台账）",
)
MODEL_WARNING = "> ⚠ 未核实：以下内容由模型生成，未经独立核实，不得作为审批依据。"
MODEL_LABEL = "模型生成·未核实"


def md_cell(value: Any, limit: int = CELL_LIMIT) -> str:
    """把不可信文本规范化为单行 Markdown 单元格内容。

    - 脱敏后折叠所有空白（含换行），杜绝用换行跳出表格/伪造标题；
    - 转义 HTML 特殊字符与 Markdown 结构字符（保留中文引号、括号等正常标点）；
    - 超长截断并标记。
    """
    text = _clean("" if value is None else str(value))
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE.sub(_md_sub, text)
    if len(text) > limit:
        text = text[:limit].rstrip() + "…（已截断）"
    return text


class Scribe:
    role = "scribe"

    def __init__(self, out_dir: str | Path):
        self.out_dir = Path(out_dir)
        self.reports_dir = self.out_dir / "reports"
        self.approvals_dir = self.out_dir / "approvals"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.approvals_dir.mkdir(parents=True, exist_ok=True)

    # ---------- 公共片段 ----------

    def _evidence_table(self, case: AuditCase, add) -> None:
        if not case.evidence:
            add("无。")
            return
        add("| 证据编号 | 类型 | 来源 | 摘要（sha256/16） | 长度 |")
        add("|---|---|---|---|---|")
        for e in case.evidence:
            add(
                f"| {md_cell(e.evidence_id, 80)} | {md_cell(e.kind, 40)} | {md_cell(e.source, 120)} "
                f"| `{md_cell(e.digest, 32)}` | {int(e.chars)} |"
            )

    def _rule_findings_section(self, case: AuditCase, add) -> None:
        rule_findings = [f for f in case.findings if f.origin == "rule"]
        if not rule_findings:
            add("规则引擎未命中任何确定性发现。")
            return
        add("| 编号 | 条款 | 严重度 | 说明 | 证据 |")
        add("|---|---|---|---|---|")
        for f in rule_findings:
            clause = CLAUSES.get(f.clause_id, f.clause_id)
            add(
                f"| {md_cell(f.finding_id, 80)} | {md_cell(f.clause_id, 20)} {md_cell(clause, 200)} "
                f"| {f.severity.value} | {md_cell(f.description)} "
                f"| {md_cell(', '.join(f.evidence_ids), 120)} |"
            )

    def _model_findings_rows(self, case: AuditCase, add) -> int:
        judge_findings = [f for f in case.findings if f.origin != "rule"]
        if not judge_findings:
            add("本次无模型发现。")
            return 0
        add(f"| 编号 | 条款 | 严重度 | 标注 | 说明 | 证据原文片段 | 证据 |")
        add("|---|---|---|---|---|---|---|")
        for f in judge_findings:
            clause = CLAUSES.get(f.clause_id, f.clause_id)
            label = MODEL_LABEL + ("（需人工佐证）" if f.needs_corroboration else "（规则同条款已命中）")
            add(
                f"| {md_cell(f.finding_id, 80)} | {md_cell(f.clause_id, 20)} {md_cell(clause, 200)} "
                f"| {f.severity.value} | {md_cell(label, 80)} | {md_cell(f.description)} "
                f"| {md_cell(f.evidence_quote, 200)} | {md_cell(', '.join(f.evidence_ids), 120)} |"
            )
        return len(judge_findings)

    # ---------- 审计报告 ----------

    def write_report(self, case: AuditCase, events: list[dict[str, Any]]) -> Path:
        lines: list[str] = []
        add = lines.append
        add(f"# 门神审计报告 · {md_cell(case.case_id, 80)}")
        add("")

        add(REPORT_SECTIONS[0])
        add("")
        add("| 项 | 值 |")
        add("|---|---|")
        add(f"| 关卡 | {case.gate.label} |")
        add(f"| 对象 | {md_cell(case.subject_name)}（{md_cell(case.subject_id)}） |")
        add(f"| 送审人 | {md_cell(case.submitted_by)} |")
        add(f"| 定级 | {case.level.value if case.level else '-'} |")
        add(f"| 裁决 | {case.decision.value if case.decision else '-'} |")
        add(f"| 状态 | {case.status.value} |")
        add(f"| 申诉次数 | {case.appeal_count} |")
        add(f"| 提示注入标记 | {'有（' + str(len(case.injection_flags)) + ' 项，已强制人工复核）' if case.injection_flags else '无'} |")
        add("")

        add(REPORT_SECTIONS[1])
        add("")
        self._evidence_table(case, add)
        add("")

        add(REPORT_SECTIONS[2])
        add("")
        self._rule_findings_section(case, add)
        add("")

        add(REPORT_SECTIONS[3])
        add("")
        add(MODEL_WARNING)
        add("")
        self._model_findings_rows(case, add)
        add("")

        add(REPORT_SECTIONS[4])
        add("")
        if not case.discarded_findings:
            add("无。")
        else:
            for d in case.discarded_findings:
                raw = d.get("raw", {}) if isinstance(d, dict) else {}
                clause = raw.get("clause_id", "-") if isinstance(raw, dict) else "-"
                reasons = d.get("reasons", []) if isinstance(d, dict) else []
                joined = "；".join(md_cell(r, 200) for r in reasons)
                add(f"- `{md_cell(clause, 60)}`：{joined}")
        add("")

        add(REPORT_SECTIONS[5])
        add("")
        if not case.approvals:
            add("无人工审批记录。")
        else:
            add("| 审批人 | 身份ID | 角色 | 工单 | 结论 | 意见 | 时间 |")
            add("|---|---|---|---|---|---|---|")
            for a in case.approvals:
                add(
                    f"| {md_cell(a.approver, 80)} | {md_cell(a.approver_id or '-', 80)} | {md_cell(a.role or '-', 40)} "
                    f"| {md_cell(a.ticket_id or '-', 80)} | {'通过' if a.approve else '否决'} "
                    f"| {md_cell(a.comment)} | {md_cell(a.at, 40)} |"
                )
        add("")

        add(REPORT_SECTIONS[6])
        add("")
        if not case.notes:
            add("无。")
        else:
            for n in case.notes:
                add(f"- {md_cell(n)}")
        add("")

        add(REPORT_SECTIONS[7])
        add("")
        add("> 快照锚定事件 CASE_SNAPSHOT 已在台账中留痕，此处省略其明细。")
        add("")
        add("| 序号 | 时间 | 角色 | 事件 | 载荷 |")
        add("|---|---|---|---|---|")
        for ev in events:
            if ev["event_type"] == "CASE_SNAPSHOT":
                continue
            payload = ev["payload"]
            summary = ", ".join(f"{k}={v}" for k, v in payload.items()) or "-"
            add(
                f"| {int(ev['seq'])} | {md_cell(ev['ts'], 40)} | {md_cell(ev['actor'], 60)} "
                f"| {md_cell(ev['event_type'], 60)} | {md_cell(summary)} |"
            )
        add("")

        path = self.reports_dir / f"{case.case_id}.md"
        path.write_text("\n".join(lines), encoding="utf-8")
        return path

    # ---------- 审批视图（模型文本默认折叠） ----------

    def render_approval_view(self, case: AuditCase) -> str:
        """审批人视图：证据摘要与规则事实现行展示；模型意见默认折叠在 <details> 中。"""
        lines: list[str] = []
        add = lines.append
        add(f"# 门神审批视图 · {md_cell(case.case_id, 80)}")
        add("")
        add("> 审批依据：下方“证据摘要”“规则引擎事实（确定性）”为确定性内容；模型意见默认折叠。")
        add("")
        add("| 项 | 值 |")
        add("|---|---|")
        add(f"| 关卡 | {case.gate.label} |")
        add(f"| 对象 | {md_cell(case.subject_name)}（{md_cell(case.subject_id)}） |")
        add(f"| 定级 | {case.level.value if case.level else '-'} |")
        add(f"| 状态 | {case.status.value} |")
        add("")

        add("## 证据摘要")
        add("")
        self._evidence_table(case, add)
        add("")

        add("## 规则引擎事实（确定性）")
        add("")
        self._rule_findings_section(case, add)
        add("")

        add("## 提示注入标记")
        add("")
        if not case.injection_flags:
            add("无。")
        else:
            add(f"> ⚠ 未核实：检测到 {len(case.injection_flags)} 项疑似提示注入，模型意见按低可信处理，请以独立证据为准。")
            add("")
            for flag in case.injection_flags:
                add(
                    f"- {md_cell(flag.get('pattern', '-'), 40)} {md_cell(flag.get('label', ''), 80)}"
                    f"（{md_cell(flag.get('evidence_id', '-'), 80)}）"
                )
        add("")

        add("## 模型意见（未核实，默认折叠）")
        add("")
        add("<details>")
        add("<summary>展开查看模型原始意见（未核实，仅作线索；默认折叠，展开需留痕）</summary>")
        add("")
        add(MODEL_WARNING)
        add("")
        self._model_findings_rows(case, add)
        add("")
        add("</details>")
        add("")
        return "\n".join(lines)

    def write_approval_view(self, case: AuditCase) -> Path:
        path = self.approvals_dir / f"{case.case_id}.approval.md"
        path.write_text(self.render_approval_view(case), encoding="utf-8")
        return path
