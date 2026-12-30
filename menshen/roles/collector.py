"""取证员：只读拉取样本、元数据与附件，产出带摘要的证据清单。不做任何判断。

整改 R-MS-02：样本原文写入隔离区（vault），返回的 Evidence 只带摘要与长度；
取证员只写隔离区、不写台账/报告，不具备状态变更权限。
"""
from __future__ import annotations

import json

from ..models import Evidence, Submission
from ..vault import EvidenceVault


class Collector:
    role = "collector"

    def collect(self, case_id: str, submission: Submission, vault: EvidenceVault) -> list[Evidence]:
        items: list[Evidence] = []
        seq = 0

        def add(kind: str, source: str, content: str) -> None:
            nonlocal seq
            seq += 1
            evidence_id = f"{case_id}-EV{seq:02d}"
            vault.store(evidence_id, kind, content)  # 原文只进隔离区
            items.append(
                Evidence(
                    evidence_id=evidence_id,
                    kind=kind,
                    source=source,
                    digest=Evidence.digest_of(content),
                    chars=len(content),
                )
            )

        for idx, text in enumerate(submission.samples, 1):
            add("sample_text", f"submission.samples[{idx}]", text)
        for name, content in submission.documents.items():
            add(name, f"submission.documents.{name}", content)

        # 元数据固定放在最后，content 为规范化 JSON 字符串
        add("metadata", "submission.metadata", json.dumps(submission.metadata, ensure_ascii=False, sort_keys=True))
        return items
