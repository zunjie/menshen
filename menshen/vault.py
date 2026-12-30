"""证据隔离区（内存）：原始样本文本只在这里暂存，不进审计单、不进快照、不落库。

整改 R-MS-02（Rule of Two）：
- 取证员把样本原文写入隔离区，审计单里的 Evidence 只保留编号/类型/来源/摘要/长度；
- 规则引擎（只读、无写权限）与判官（只读、无写权限）通过本隔离区的专用视图读取原文；
- 主控（写台账/写报告）不读取也不持有任何原文，只处理结构化结果；
- 隔离区只在进程内存中存在，进程退出即释放；申诉重审时由取证员按送审材料重新收集。
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

from .models import AuditCase, Evidence


class VaultError(RuntimeError):
    pass


class EvidenceVault:
    """按证据编号保存原文；对外只提供按用途裁剪的只读视图。"""

    def __init__(self) -> None:
        self._items: dict[str, tuple[str, str]] = {}

    # ---------- 写入：仅取证员阶段调用 ----------
    def store(self, evidence_id: str, kind: str, content: str) -> None:
        self._items[evidence_id] = (kind, content)

    def purge(self, evidence_id: str | None = None) -> int:
        if evidence_id is None:
            n = len(self._items)
            self._items.clear()
            return n
        return 1 if self._items.pop(evidence_id, None) is not None else 0

    # ---------- 读取：按角色裁剪 ----------
    def rule_view(self, case: AuditCase) -> "RuleView":
        """规则引擎视图：只返回本案证据的只读副本（含原文）。"""
        copied: list[Evidence] = []
        for e in case.evidence:
            kind, text = self._items.get(e.evidence_id, (e.kind, ""))
            copied.append(replace(e, content=text))
        return RuleView(case.gate, copied)

    def judge_items(self, case: AuditCase) -> list[dict[str, Any]]:
        """判官视图：只给 sample_text 的编号与原文，不带元数据以外的上下文。"""
        return [
            {"evidence_id": e.evidence_id, "content": self._items.get(e.evidence_id, ("", ""))[1]}
            for e in case.evidence
            if e.kind == "sample_text"
        ]

    def text_of(self, evidence_id: str) -> str:
        """按证据编号读取原文（仅判官引用校验等受控路径使用，不对外输出）。"""
        return self._items.get(evidence_id, ("", ""))[1]

    def __len__(self) -> int:
        return len(self._items)


class RuleView:
    """规则检查函数的输入视图，字段与 AuditCase 兼容（gate / evidence）。"""

    def __init__(self, gate: Any, evidence: list[Evidence]):
        self.gate = gate
        self.evidence = evidence
