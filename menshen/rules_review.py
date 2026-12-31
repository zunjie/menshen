"""规则/条款法务复核台账与生产门禁。

遗留边界：规则集已扩到 21 条规则 / 18 条条款，均为示意实现，条号与表述须经法务复核
后再上线。本模块把“复核状态”变成机器可校验的台账（rules_review.json）：
- 每条规则、每个条款都记录来源、条号、依据摘录、复核状态（pending_legal_review /
  in_review / approved / rejected）、复核人、复核日期与生效日期；
- 标记为 approved 的条目必须同时填写复核人、复核日期与生效日期，否则加载即报错；
- `assert_production_ready()` 在生产门禁下逐项拒绝未复核条目；
- `apply_report()` 把复核结论/校准结果写入台账（写回时保持 JSON 结构稳定，供审计比对）。
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

REVIEW_PATH = Path(__file__).with_name("rules_review.json")
REVIEW_SCHEMA = "menshen.rules_review/v1"
STATUSES = ("pending_legal_review", "in_review", "approved", "rejected")
APPROVED = "approved"


class RulesReviewError(RuntimeError):
    """规则/条款复核台账格式非法，或生产门禁下存在未复核条目。"""


@dataclass(frozen=True)
class ReviewItem:
    item_id: str
    status: str
    reviewer: str = ""
    reviewed_at: str = ""
    effective_date: str = ""
    notes: str = ""

    @property
    def approved(self) -> bool:
        return self.status == APPROVED


class ReviewBook:
    """规则与条款复核台账（只读视图 + 生产门禁判断）。"""

    def __init__(self, clauses: dict[str, dict[str, Any]], rules: dict[str, dict[str, Any]], updated_at: str = "", note: str = ""):
        if not isinstance(clauses, dict) or not isinstance(rules, dict):
            raise RulesReviewError("复核台账必须包含 clauses 与 rules 映射")
        self.clauses: dict[str, ReviewItem] = {}
        self.rules: dict[str, ReviewItem] = {}
        self.raw_clauses = clauses
        self.raw_rules = rules
        self.updated_at = updated_at
        self.note = note
        for cid, entry in clauses.items():
            self.clauses[cid] = self._item(cid, entry, kind="clause")
        for rid, entry in rules.items():
            self.rules[rid] = self._item(rid, entry, kind="rule")
            clause_id = entry.get("clause_id") if isinstance(entry, dict) else None
            if clause_id not in self.clauses:
                raise RulesReviewError(f"规则 {rid} 引用了不存在的条款: {clause_id}")

    @staticmethod
    def _item(item_id: str, entry: Any, *, kind: str) -> ReviewItem:
        if not isinstance(entry, dict):
            raise RulesReviewError(f"{kind} {item_id} 复核条目必须为对象")
        status = entry.get("review_status")
        if status not in STATUSES:
            raise RulesReviewError(f"{kind} {item_id} 复核状态非法: {status}")
        reviewer = str(entry.get("reviewer") or "").strip()
        reviewed_at = str(entry.get("reviewed_at") or "").strip()
        effective_date = str(entry.get("effective_date") or "").strip()
        if status == APPROVED:
            if not (reviewer and reviewed_at and effective_date):
                raise RulesReviewError(f"{kind} {item_id} 标记为 approved 但缺少复核人/复核日期/生效日期")
            for value, label in ((reviewed_at, "复核日期"), (effective_date, "生效日期")):
                try:
                    date.fromisoformat(value)
                except ValueError as exc:
                    raise RulesReviewError(f"{kind} {item_id} {label} 格式非法（需 YYYY-MM-DD）") from exc
        return ReviewItem(item_id=item_id, status=status, reviewer=reviewer, reviewed_at=reviewed_at, effective_date=effective_date, notes=str(entry.get("notes") or ""))

    def clause_status(self, clause_id: str) -> str:
        item = self.clauses.get(clause_id)
        return item.status if item else "pending_legal_review"

    def rule_status(self, rule_id: str) -> str:
        item = self.rules.get(rule_id)
        return item.status if item else "pending_legal_review"

    def pending_rules(self) -> list[str]:
        return sorted(rid for rid, item in self.rules.items() if not item.approved)

    def pending_clauses(self) -> list[str]:
        return sorted(cid for cid, item in self.clauses.items() if not item.approved)

    def rule_clause_pending(self, rule_id: str) -> bool:
        entry = self.raw_rules.get(rule_id, {})
        clause_id = entry.get("clause_id") if isinstance(entry, dict) else None
        return (not self.rules.get(rule_id, ReviewItem(rule_id, "pending_legal_review")).approved) or (
            not self.clauses.get(clause_id or "", ReviewItem(clause_id or "", "pending_legal_review")).approved
        )

    def pending_rules_with_clause(self) -> list[str]:
        """规则本身或其引用条款未获法务批准的规则列表。"""
        return sorted(rid for rid in self.rules if self.rule_clause_pending(rid))

    def summary(self) -> dict[str, Any]:
        return {
            "schema": REVIEW_SCHEMA,
            "updated_at": self.updated_at,
            "clauses_total": len(self.clauses),
            "clauses_approved": len(self.clauses) - len(self.pending_clauses()),
            "rules_total": len(self.rules),
            "rules_approved": len(self.rules) - len(self.pending_rules()),
            "pending_clauses": self.pending_clauses(),
            "pending_rules": self.pending_rules(),
            "pending_rules_with_clause": self.pending_rules_with_clause(),
            "production_ready": not self.pending_rules_with_clause() and not self.pending_clauses(),
        }

    def assert_production_ready(self) -> None:
        pending_rules = self.pending_rules_with_clause()
        pending_clauses = self.pending_clauses()
        if pending_rules or pending_clauses:
            raise RulesReviewError(
                "规则/条款尚未完成法务复核，禁止以生产模式启动："
                f"待复核规则 {len(pending_rules)} 条（{', '.join(pending_rules[:5])}{'…' if len(pending_rules) > 5 else ''}），"
                f"待复核条款 {len(pending_clauses)} 条（{', '.join(pending_clauses[:5])}{'…' if len(pending_clauses) > 5 else ''}）"
            )

    def rules_using(self, rule_ids: list[str]) -> dict[str, Any]:
        """给定命中规则列表，返回其中尚未完成法务复核的规则与条款（用于报告备注）。"""
        routes = set(rule_ids)
        pending_rules = sorted(rid for rid in routes if rid in self.rules and self.rule_clause_pending(rid))
        pending_clauses = sorted({str(self.raw_rules[rid].get("clause_id")) for rid in routes if rid in self.raw_rules and self.rule_clause_pending(rid)})
        return {"pending_rules": pending_rules, "pending_clauses": pending_clauses}


def load_review(path: str | Path | None = None) -> ReviewBook:
    target = Path(path) if path is not None else REVIEW_PATH
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RulesReviewError(f"规则复核台账不可读: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != REVIEW_SCHEMA:
        raise RulesReviewError("规则复核台账 schema 不受支持")
    return ReviewBook(data.get("clauses", {}), data.get("rules", {}), updated_at=str(data.get("updated_at") or ""), note=str(data.get("note") or ""))


def review_summary(path: str | Path | None = None) -> dict[str, Any]:
    return load_review(path).summary()


def production_readiness(review: ReviewBook | None = None, config: Any = None) -> dict[str, Any]:
    """生产上线门禁：规则/条款须完成法务复核，且检测配置须已按业务语料校准。"""
    from .calibration import load_detection_config

    book = review or load_review()
    cfg = config or load_detection_config()
    summary = book.summary()
    issues: list[str] = []
    if summary["pending_rules_with_clause"]:
        issues.append(f"规则/条款待法务复核：待复核规则 {len(summary['pending_rules_with_clause'])} 条、待复核条款 {len(summary['pending_clauses'])} 条")
    elif summary["pending_clauses"]:
        issues.append(f"条款待法务复核：待复核条款 {len(summary['pending_clauses'])} 条")
    if not cfg.calibrated or cfg.calibration_status != "calibrated":
        issues.append(f"检测配置 {cfg.profile} 尚未按真实业务语料完成校准（calibrated={cfg.calibrated}, status={cfg.calibration_status}）")
    return {
        "ok": not issues,
        "issues": issues,
        "rules": summary,
        "detection": {
            "profile": cfg.profile,
            "calibrated": cfg.calibrated,
            "status": cfg.calibration_status,
            "source": cfg.source,
        },
    }


def assert_production_ready(path: str | Path | None = None) -> None:
    load_review(path).assert_production_ready()
