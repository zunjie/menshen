"""书吏：把审计单与事件链写成只读审计报告。只写不改，不参与判定。

整改：
- R-MS-04：所有动态文本按目标渲染器净化（Markdown 转义结构字符、HTML 实体转义并加 CSP、
  纯文本剔除控制/双向覆盖字符），不可信文本无法改变报告结构；章节集合固定。
- R-MS-06：规则事实与模型意见分栏；模型意见带固定“模型生成·未核实”标注与警示；
  审批视图默认不展示模型文本（折叠封存），仅持有效签名身份断言并填写理由的受控展开才渲染，
  且由主控记录 ``APPROVAL_VIEW_EXPANDED`` 事件留痕。
- 失败终态：``write_failure_report`` 复用同一模板，额外输出“失败说明（FAILED 终态）”章节。
- 多渲染器：``markdown``（默认，.md）/ ``html``（.html，所有动态值再次 HTML 转义并禁用脚本）/
  ``text``（.txt，纯文本）；下游非 Markdown 视图应使用对应渲染器产物或按该渲染器再次净化。
"""
from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any

from ..models import AuditCase
from ..policy import CLAUSES
from ..redact import redact_text as _clean

CELL_LIMIT = 500
_MD_ESCAPE = re.compile(r"([\\`*{}\[\]()#+!|~])|(?<!\w)_(?!\w)")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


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
FAILURE_SECTION = "## 失败说明（FAILED 终态）"
MODEL_WARNING = "> ⚠ 未核实：以下内容由模型生成，未经独立核实，不得作为审批依据。"
MODEL_WARNING_TEXT = "⚠ 未核实：以下内容由模型生成，未经独立核实，不得作为审批依据。"
MODEL_LABEL = "模型生成·未核实"
RENDERERS = ("markdown", "html", "text")


def _plain_text(value: Any, limit: int = CELL_LIMIT) -> str:
    text = _clean("" if value is None else str(value))
    text = _CONTROL_RE.sub("", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[:limit].rstrip() + "…（已截断）"
    return text


def md_cell(value: Any, limit: int = CELL_LIMIT) -> str:
    """把不可信文本规范化为单行 Markdown 单元格内容（脱敏 + 折叠换行 + 结构字符转义）。"""
    text = _plain_text(value, limit)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE.sub(_md_sub, text)
    return text


def html_cell(value: Any, limit: int = CELL_LIMIT) -> str:
    """HTML 渲染器单元格：脱敏 + 去控制/双向字符 + 折叠空白 + 完整 HTML 实体转义。"""
    return html.escape(_plain_text(value, limit), quote=True)


def text_cell(value: Any, limit: int = CELL_LIMIT) -> str:
    """纯文本渲染器单元格：脱敏 + 去控制/双向字符 + 折叠空白（保留 < > 等原样文字）。"""
    return _plain_text(value, limit)


def sanitize_for_renderer(value: Any, renderer: str = "markdown", limit: int = CELL_LIMIT) -> str:
    """按目标渲染器净化不可信文本；未知渲染器直接拒绝（fail closed）。"""
    if renderer == "markdown":
        return md_cell(value, limit)
    if renderer == "html":
        return html_cell(value, limit)
    if renderer == "text":
        return text_cell(value, limit)
    raise ValueError(f"不支持的渲染器: {renderer}")


class Scribe:
    role = "scribe"

    def __init__(self, out_dir: str | Path):
        self.out_dir = Path(out_dir)
        self.reports_dir = self.out_dir / "reports"
        self.approvals_dir = self.out_dir / "approvals"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.approvals_dir.mkdir(parents=True, exist_ok=True)

    # ---------- 结构化报告块 ----------
    # 块类型：("h1", text) / ("h2", text) / ("p", text) / ("quote", text)
    #         ("table", headers, rows) / ("bullets", [text])；动态文本保留原文，由渲染器统一净化。

    def _evidence_rows(self, case: AuditCase) -> tuple[list[str], list[list[str]]]:
        headers = ["证据编号", "类型", "来源", "摘要（sha256/16）", "长度"]
        rows = [
            [e.evidence_id, e.kind, e.source, f"`{e.digest}`", str(int(e.chars))]
            for e in case.evidence
        ]
        return headers, rows

    def _rule_finding_rows(self, case: AuditCase) -> tuple[list[str], list[list[str]]]:
        headers = ["编号", "条款", "严重度", "说明", "证据"]
        rows = []
        for f in case.findings:
            if f.origin != "rule":
                continue
            clause = CLAUSES.get(f.clause_id, f.clause_id)
            rows.append(
                [f.finding_id, f"{f.clause_id} {clause}", f.severity.value, f.description, ", ".join(f.evidence_ids)]
            )
        return headers, rows

    def _model_finding_rows(self, case: AuditCase) -> tuple[list[str], list[list[str]]]:
        headers = ["编号", "条款", "严重度", "标注", "说明", "证据原文片段", "证据"]
        rows = []
        for f in case.findings:
            if f.origin == "rule":
                continue
            clause = CLAUSES.get(f.clause_id, f.clause_id)
            label = MODEL_LABEL + ("（需人工佐证）" if f.needs_corroboration else "（规则同条款已命中）")
            rows.append(
                [
                    f.finding_id,
                    f"{f.clause_id} {clause}",
                    f.severity.value,
                    label,
                    f.description,
                    f.evidence_quote,
                    ", ".join(f.evidence_ids),
                ]
            )
        return headers, rows

    def _basic_rows(self, case: AuditCase) -> list[list[str]]:
        injection = (
            f"有（{len(case.injection_flags)} 项，已强制人工复核）" if case.injection_flags else "无"
        )
        return [
            ["关卡", case.gate.label],
            ["对象", f"{case.subject_name}（{case.subject_id}）"],
            ["送审人", case.submitted_by],
            ["定级", case.level.value if case.level else "-"],
            ["裁决", case.decision.value if case.decision else "-"],
            ["状态", case.status.value],
            ["申诉次数", str(case.appeal_count)],
            ["提示注入标记", injection],
        ]

    def _failure_blocks(self, case: AuditCase) -> list[tuple[Any, ...]]:
        blocks: list[tuple[Any, ...]] = [
            ("h2", FAILURE_SECTION),
            (
                "quote",
                "⚠ 失败终态：本案未能完成评估或已中止，未产生放行裁决；以下记录失败原因、已完成步骤与留痕事件，供对外说明与追责使用。",
            ),
        ]
        failure_notes = [n for n in case.notes if str(n).startswith("失败终态（")]
        if failure_notes:
            blocks.append(("bullets", failure_notes))
        elif case.notes:
            blocks.append(("bullets", case.notes))
        else:
            blocks.append(("p", "无失败说明。"))
        if case.requires_human:
            blocks.append(("p", "该案件需要人工介入处理，系统不会自动放行。"))
        return blocks

    def _report_blocks(self, case: AuditCase, events: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
        blocks: list[tuple[Any, ...]] = [("h1", f"门神审计报告 · {case.case_id}")]
        blocks.append(("h2", REPORT_SECTIONS[0]))
        blocks.append(("table", ["项", "值"], self._basic_rows(case)))
        if case.status.value == "FAILED":
            blocks.extend(self._failure_blocks(case))

        blocks.append(("h2", REPORT_SECTIONS[1]))
        if not case.evidence:
            blocks.append(("p", "无。"))
        else:
            h, r = self._evidence_rows(case)
            blocks.append(("table", h, r))

        blocks.append(("h2", REPORT_SECTIONS[2]))
        h, r = self._rule_finding_rows(case)
        if not r:
            blocks.append(("p", "规则引擎未命中任何确定性发现。"))
        else:
            blocks.append(("table", h, r))

        blocks.append(("h2", REPORT_SECTIONS[3]))
        blocks.append(("quote", MODEL_WARNING_TEXT))
        h, r = self._model_finding_rows(case)
        if not r:
            blocks.append(("p", "本次无模型发现。"))
        else:
            blocks.append(("table", h, r))

        blocks.append(("h2", REPORT_SECTIONS[4]))
        if not case.discarded_findings:
            blocks.append(("p", "无。"))
        else:
            bullets = []
            for d in case.discarded_findings:
                raw = d.get("raw", {}) if isinstance(d, dict) else {}
                clause = raw.get("clause_id", "-") if isinstance(raw, dict) else "-"
                reasons = d.get("reasons", []) if isinstance(d, dict) else []
                joined = "；".join(str(r) for r in reasons)
                bullets.append(f"{clause}：{joined}")
            blocks.append(("bullets", bullets))

        blocks.append(("h2", REPORT_SECTIONS[5]))
        if not case.approvals:
            blocks.append(("p", "无人工审批记录。"))
        else:
            rows = [
                [
                    a.approver,
                    a.approver_id or "-",
                    a.role or "-",
                    a.ticket_id or "-",
                    "通过" if a.approve else "否决",
                    a.comment,
                    a.at,
                ]
                for a in case.approvals
            ]
            blocks.append(("table", ["审批人", "身份ID", "角色", "工单", "结论", "意见", "时间"], rows))

        blocks.append(("h2", REPORT_SECTIONS[6]))
        if case.notes:
            blocks.append(("bullets", list(case.notes)))
        else:
            blocks.append(("p", "无。"))

        blocks.append(("h2", REPORT_SECTIONS[7]))
        blocks.append(("quote", "快照锚定事件 CASE_SNAPSHOT 已在台账中留痕，此处省略其明细。"))
        rows = []
        for ev in events:
            if ev["event_type"] == "CASE_SNAPSHOT":
                continue
            payload = ev.get("payload") or {}
            summary = ", ".join(f"{k}={v}" for k, v in payload.items()) or "-"
            rows.append([str(int(ev["seq"])), str(ev.get("ts", "")), str(ev.get("actor", "")), str(ev.get("event_type", "")), summary])
        blocks.append(("table", ["序号", "时间", "角色", "事件", "载荷"], rows))
        return blocks

    # ---------- 多渲染器 ----------

    @staticmethod
    def _cell_fn(renderer: str):
        if renderer == "markdown":
            return md_cell
        if renderer == "html":
            return html_cell
        if renderer == "text":
            return text_cell
        raise ValueError(f"不支持的渲染器: {renderer}")

    def _render_markdown(self, blocks: list[tuple[Any, ...]]) -> str:
        cell = md_cell
        lines: list[str] = []
        for block in blocks:
            kind = block[0]
            if kind == "h1":
                lines.extend([f"# {cell(block[1], 80)}", ""])
            elif kind == "h2":
                # 固定章节名由代码生成，直接用 Markdown 原文；动态章节内容走 cell
                name = str(block[1])
                lines.extend([name if name.startswith("## ") else f"## {cell(name)}", ""])
            elif kind == "p":
                lines.extend([cell(block[1]), ""])
            elif kind == "quote":
                lines.extend([f"> {cell(block[1])}", ""])
            elif kind == "bullets":
                lines.extend(f"- {cell(item)}" for item in block[1])
                lines.append("")
            elif kind == "table":
                headers, rows = block[1], block[2]
                lines.append("| " + " | ".join(cell(h, 80) for h in headers) + " |")
                lines.append("|" + "|".join("---" for _ in headers) + "|")
                for row in rows:
                    cells = []
                    for idx, value in enumerate(row):
                        limit = 80 if idx == 0 and len(headers) == 5 and headers[0] in ("编号", "证据编号", "序号") else (200 if headers[idx] in ("条款", "标注", "证据编号", "证据") else CELL_LIMIT)
                        if headers[idx] == "说明" or headers[idx] == "证据原文片段":
                            limit = 500 if headers[idx] == "说明" else 200
                        if headers[idx] == "载荷":
                            limit = CELL_LIMIT
                        cells.append(cell(value, limit))
                    lines.append("| " + " | ".join(cells) + " |")
                lines.append("")
            else:
                raise ValueError(f"未知报告块类型: {kind}")
        return "\n".join(lines).rstrip("\n") + "\n"

    def _render_html(self, blocks: list[tuple[Any, ...]]) -> str:
        cell = html_cell
        parts: list[str] = [
            "<!DOCTYPE html>",
            '<html lang="zh-CN">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
            "<meta name=\"referrer\" content=\"no-referrer\">",
            f"<title>{cell(blocks[0][1] if blocks else '门神审计报告', 120)}</title>",
            "<style>body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;line-height:1.5;margin:24px;}"
            "table{border-collapse:collapse;margin:8px 0;}th,td{border:1px solid #bbb;padding:4px 8px;vertical-align:top;text-align:left;}"
            "th{background:#f2f2f2;}blockquote{border-left:4px solid #b00;margin:8px 0;padding:4px 12px;background:#fff5f5;}"
            "code{background:#f4f4f4;padding:0 3px;}</style>",
            "</head>",
            "<body>",
        ]
        for block in blocks:
            kind = block[0]
            if kind == "h1":
                parts.append(f"<h1>{cell(block[1], 120)}</h1>")
            elif kind == "h2":
                name = str(block[1])
                text = name[3:] if name.startswith("## ") else name
                parts.append(f"<h2>{cell(text, 120)}</h2>")
            elif kind == "p":
                parts.append(f"<p>{cell(block[1])}</p>")
            elif kind == "quote":
                parts.append(f"<blockquote>{cell(block[1])}</blockquote>")
            elif kind == "bullets":
                parts.append("<ul>" + "".join(f"<li>{cell(item)}</li>" for item in block[1]) + "</ul>")
            elif kind == "table":
                headers, rows = block[1], block[2]
                out = ["<table><thead><tr>"]
                out.extend(f"<th>{cell(h, 80)}</th>" for h in headers)
                out.append("</tr></thead><tbody>")
                for row in rows:
                    out.append("<tr>")
                    for value in row:
                        text = cell(value)
                        if len(text) >= 2 and text.startswith("`") and text.endswith("`"):
                            text = f"<code>{cell(str(value).strip('`'), 64)}</code>"
                        out.append(f"<td>{text}</td>")
                    out.append("</tr>")
                out.append("</tbody></table>")
                parts.append("".join(out))
            else:
                raise ValueError(f"未知报告块类型: {kind}")
        parts.extend(["</body>", "</html>", ""])
        return "\n".join(parts)

    def _render_text(self, blocks: list[tuple[Any, ...]]) -> str:
        cell = text_cell
        lines: list[str] = []
        for block in blocks:
            kind = block[0]
            if kind == "h1":
                lines.extend([f"==== {cell(block[1], 120)} ====", ""])
            elif kind == "h2":
                name = str(block[1])
                text = name[3:] if name.startswith("## ") else name
                lines.extend([f"---- {cell(text, 120)} ----", ""])
            elif kind == "p":
                lines.extend([cell(block[1]), ""])
            elif kind == "quote":
                lines.extend([f"! {cell(block[1])}", ""])
            elif kind == "bullets":
                lines.extend(f"- {cell(item)}" for item in block[1])
                lines.append("")
            elif kind == "table":
                headers, rows = block[1], block[2]
                lines.append(" | ".join(cell(h, 80) for h in headers))
                lines.append(" | ".join("---" for _ in headers))
                for row in rows:
                    lines.append(" | ".join(cell(v) for v in row))
                lines.append("")
            else:
                raise ValueError(f"未知报告块类型: {kind}")
        return "\n".join(lines).rstrip("\n") + "\n"

    def render_report(self, case: AuditCase, events: list[dict[str, Any]], renderer: str = "markdown") -> str:
        """渲染报告：renderer ∈ markdown / html / text；动态文本按目标渲染器净化。"""
        if renderer not in RENDERERS:
            raise ValueError(f"不支持的渲染器: {renderer}")
        blocks = self._report_blocks(case, events)
        if renderer == "markdown":
            return self._render_markdown(blocks)
        if renderer == "html":
            return self._render_html(blocks)
        return self._render_text(blocks)

    def write_report(self, case: AuditCase, events: list[dict[str, Any]], renderer: str = "markdown") -> Path:
        suffix = {"markdown": ".md", "html": ".html", "text": ".txt"}[renderer] if renderer in RENDERERS else ""
        if not suffix:
            raise ValueError(f"不支持的渲染器: {renderer}")
        path = self.reports_dir / f"{case.case_id}{suffix}"
        path.write_text(self.render_report(case, events, renderer=renderer), encoding="utf-8")
        return path

    def write_failure_report(self, case: AuditCase, events: list[dict[str, Any]], renderer: str = "markdown") -> Path:
        """失败终态报告：复用同一模板，输出“失败说明（FAILED 终态）”章节。"""
        return self.write_report(case, events, renderer=renderer)

    # ---------- 审批视图（模型文本默认封存折叠，受控展开） ----------

    def _approval_view_lines(self, case: AuditCase, *, include_model: bool, viewer: dict[str, Any] | None) -> list[str]:
        lines: list[str] = []
        add = lines.append
        add(f"# 门神审批视图 · {md_cell(case.case_id, 80)}")
        add("")
        add("> 审批依据：下方“证据摘要”“规则引擎事实（确定性）”为确定性内容；模型意见默认折叠封存，仅受控展开后可见。")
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
        h, r = self._evidence_rows(case)
        if not case.evidence:
            add("无。")
        else:
            add("| " + " | ".join(md_cell(x, 80) for x in h) + " |")
            add("|" + "|".join("---" for _ in h) + "|")
            for row in r:
                add(
                    f"| {md_cell(row[0], 80)} | {md_cell(row[1], 40)} | {md_cell(row[2], 120)} "
                    f"| `{md_cell(str(row[3]).strip('`'), 32)}` | {row[4]} |"
                )
        add("")

        add("## 规则引擎事实（确定性）")
        add("")
        h, r = self._rule_finding_rows(case)
        if not r:
            add("规则引擎未命中任何确定性发现。")
        else:
            add("| " + " | ".join(md_cell(x, 80) for x in h) + " |")
            add("|" + "|".join("---" for _ in h) + "|")
            for row in r:
                add(
                    f"| {md_cell(row[0], 80)} | {md_cell(row[1], 200)} | {md_cell(row[2], 20)} "
                    f"| {md_cell(row[3], 500)} | {md_cell(row[4], 120)} |"
                )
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

        if include_model:
            add("## 模型意见（未核实，已受控展开）")
            add("")
            add("<details open>")
            add("<summary>已受控展开（操作已写入审计台账 APPROVAL_VIEW_EXPANDED）</summary>")
            add("")
            add(MODEL_WARNING)
            add("")
            h, r = self._model_finding_rows(case)
            if not r:
                add("本次无模型发现。")
            else:
                add("| " + " | ".join(md_cell(x, 80) for x in h) + " |")
                add("|" + "|".join("---" for _ in h) + "|")
                for row in r:
                    add(
                        f"| {md_cell(row[0], 80)} | {md_cell(row[1], 200)} | {md_cell(row[2], 20)} "
                        f"| {md_cell(row[3], 80)} | {md_cell(row[4], 500)} | {md_cell(row[5], 200)} "
                        f"| {md_cell(row[6], 120)} |"
                    )
            add("")
            add("</details>")
            add("")
            if viewer:
                add(
                    f"> 展开人：{md_cell(viewer.get('subject', '-'), 80)}（角色 {md_cell(viewer.get('role', '-'), 40)}，"
                    f"工单 {md_cell(viewer.get('ticket_id', '-'), 80)}，断言 {md_cell(viewer.get('assertion_id', '-'), 80)}）"
                    f"；理由：{md_cell(viewer.get('reason', '-'), 200)}"
                )
                add("")
        else:
            add("## 模型意见（未核实，默认折叠封存）")
            add("")
            add("<details>")
            add("<summary>模型意见未核实，已折叠封存；需持签名身份断言申请受控展开并留痕</summary>")
            add("")
            add("> ⚠ 未核实：模型意见默认不展示；请调用受控展开接口（有效审批身份断言 + 理由），操作将写入审计事件 APPROVAL_VIEW_EXPANDED。")
            add("")
            add("</details>")
            add("")
        return lines

    def render_approval_view(
        self,
        case: AuditCase,
        *,
        include_model: bool = False,
        viewer: dict[str, Any] | None = None,
    ) -> str:
        """审批人视图：默认不渲染模型文本（仅折叠占位）；include_model=True 时为受控展开态。"""
        return "\n".join(self._approval_view_lines(case, include_model=bool(include_model), viewer=viewer))

    def write_approval_view(self, case: AuditCase) -> Path:
        path = self.approvals_dir / f"{case.case_id}.approval.md"
        path.write_text(self.render_approval_view(case, include_model=False), encoding="utf-8")
        return path
