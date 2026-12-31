"""审计数据模型：审计单、证据、发现、审批与序列化。"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from .redact import sanitize


class Gate(str, Enum):
    CORPUS_INTAKE = "CORPUS_INTAKE"
    MODEL_RELEASE = "MODEL_RELEASE"
    INFERENCE_EGRESS = "INFERENCE_EGRESS"

    @property
    def label(self) -> str:
        return {
            Gate.CORPUS_INTAKE: "语料入库关",
            Gate.MODEL_RELEASE: "模型发布关",
            Gate.INFERENCE_EGRESS: "推理外发关",
        }[self]


class Level(str, Enum):
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class Status(str, Enum):
    RECEIVED = "RECEIVED"
    EVIDENCED = "EVIDENCED"
    ASSESSED = "ASSESSED"
    GRADED = "GRADED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CLOSED = "CLOSED"
    APPEALED = "APPEALED"
    FAILED = "FAILED"


class Decision(str, Enum):
    AUTO_PASS = "AUTO_PASS"
    AUTO_BLOCK = "AUTO_BLOCK"
    HUMAN_APPROVE = "HUMAN_APPROVE"
    HUMAN_REJECT = "HUMAN_REJECT"
    TIMEOUT_BLOCK = "TIMEOUT_BLOCK"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Disposition(str, Enum):
    AUTO_BLOCK = "auto_block"
    HUMAN = "human"
    ESCALATE = "escalate"


SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


@dataclass(frozen=True)
class Submission:
    """送审材料。只读视图，取证员只能读取，不能修改。"""

    subject_id: str
    subject_name: str
    submitted_by: str
    samples: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    documents: dict[str, str] = field(default_factory=dict)


def submission_to_dict(sub: Submission) -> dict[str, Any]:
    """送审材料的安全序列化形态（仅用于加密隔离存储，不进入台账/报告）。"""
    return {
        "subject_id": sub.subject_id,
        "subject_name": sub.subject_name,
        "submitted_by": sub.submitted_by,
        "samples": list(sub.samples),
        "metadata": sub.metadata,
        "documents": dict(sub.documents),
    }


def submission_from_dict(data: Any) -> Submission:
    """从加密隔离存储恢复送审材料；字段类型非法即拒绝（不信任恢复内容）。"""
    if not isinstance(data, dict):
        raise ValueError("送审材料序列化形态必须为对象")
    for key in ("subject_id", "subject_name", "submitted_by"):
        value = data.get(key)
        if not isinstance(value, str):
            raise ValueError(f"送审材料字段 {key} 必须为字符串")
    samples = data.get("samples", [])
    if not isinstance(samples, (list, tuple)) or not all(isinstance(s, str) for s in samples):
        raise ValueError("送审材料 samples 必须为字符串数组")
    documents = data.get("documents", {})
    if not isinstance(documents, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in documents.items()):
        raise ValueError("送审材料 documents 必须为字符串映射")
    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("送审材料 metadata 必须为对象")
    return Submission(
        subject_id=data["subject_id"],
        subject_name=data["subject_name"],
        submitted_by=data["submitted_by"],
        samples=tuple(samples),
        metadata=dict(metadata),
        documents=dict(documents),
    )


@dataclass
class Evidence:
    """证据元数据。

    content 仅在内存隔离区（vault）中暂存、不参与序列化；审计单与台账快照
    中的 Evidence 只保留编号/类型/来源/摘要/长度（整改 R-MS-02）。
    """

    evidence_id: str
    kind: str
    source: str
    content: str = ""
    digest: str = ""
    chars: int = 0
    readonly: bool = True

    @staticmethod
    def digest_of(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    def storage_dict(self) -> dict[str, Any]:
        """落库形态：不含原文，只含摘要与长度。"""
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind,
            "source": self.source,
            "digest": self.digest,
            "chars": self.chars,
            "readonly": self.readonly,
        }


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    clause_id: str
    severity: Severity
    description: str
    evidence_ids: list[str]
    origin: str
    disposition: Disposition
    valid: bool = True
    invalid_reason: str = ""
    # R-MS-07：模型判定必须附可核对的证据原文片段；与规则事实不一致时标记待佐证
    evidence_quote: str = ""
    needs_corroboration: bool = False


@dataclass
class Approval:
    approver: str
    approve: bool
    comment: str
    at: str
    approver_id: str = ""
    role: str = ""
    ticket_id: str = ""
    assertion_id: str = ""


@dataclass
class AuditCase:
    case_id: str
    gate: Gate
    subject_id: str
    subject_name: str
    submitted_by: str
    created_at: str
    status: Status = Status.RECEIVED
    level: Level | None = None
    decision: Decision | None = None
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    discarded_findings: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[Approval] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    appeal_count: int = 0
    appeal_reason: str = ""
    requires_human: bool = False
    recused_approvers: list[str] = field(default_factory=list)
    # R-MS-09：输入疑似提示注入的命中记录（模式编号 + 证据编号，不含原文）
    injection_flags: list[dict[str, Any]] = field(default_factory=list)
    pending_since: str | None = None
    history: list[dict[str, Any]] = field(default_factory=list)


def case_to_dict(case: AuditCase) -> dict[str, Any]:
    """生成落库/快照用的安全形态：证据不含原文，所有字符串经脱敏清洗。"""
    data = {
        "case_id": case.case_id,
        "gate": case.gate.value,
        "subject_id": case.subject_id,
        "subject_name": case.subject_name,
        "submitted_by": case.submitted_by,
        "created_at": case.created_at,
        "status": case.status.value,
        "level": case.level.value if case.level else None,
        "decision": case.decision.value if case.decision else None,
        "evidence": [e.storage_dict() for e in case.evidence],
        "findings": [
            {**asdict(f), "severity": f.severity.value, "disposition": f.disposition.value}
            for f in case.findings
        ],
        "discarded_findings": case.discarded_findings,
        "approvals": [asdict(a) for a in case.approvals],
        "notes": case.notes,
        "appeal_count": case.appeal_count,
        "appeal_reason": case.appeal_reason,
        "requires_human": case.requires_human,
        "recused_approvers": case.recused_approvers,
        "injection_flags": case.injection_flags,
        "pending_since": case.pending_since,
        "history": case.history,
    }
    return sanitize(data)


def case_from_dict(d: dict[str, Any]) -> AuditCase:
    case = AuditCase(
        case_id=d["case_id"],
        gate=Gate(d["gate"]),
        subject_id=d["subject_id"],
        subject_name=d["subject_name"],
        submitted_by=d["submitted_by"],
        created_at=d["created_at"],
        status=Status(d["status"]),
        level=Level(d["level"]) if d.get("level") else None,
        decision=Decision(d["decision"]) if d.get("decision") else None,
        discarded_findings=d.get("discarded_findings", []),
        notes=d.get("notes", []),
        appeal_count=d.get("appeal_count", 0),
        appeal_reason=d.get("appeal_reason", ""),
        requires_human=d.get("requires_human", False),
        recused_approvers=d.get("recused_approvers", []),
        injection_flags=d.get("injection_flags", []),
        pending_since=d.get("pending_since"),
        history=d.get("history", []),
    )
    case.evidence = [
        Evidence(
            evidence_id=e["evidence_id"],
            kind=e["kind"],
            source=e.get("source", ""),
            content=e.get("content", ""),
            digest=e.get("digest", ""),
            chars=int(e.get("chars", 0)),
            readonly=bool(e.get("readonly", True)),
        )
        for e in d.get("evidence", [])
    ]
    case.findings = [
        Finding(
            **{
                **f,
                "severity": Severity(f["severity"]),
                "disposition": Disposition(f["disposition"]),
            }
        )
        for f in d.get("findings", [])
    ]
    case.approvals = [
        Approval(
            approver=a["approver"],
            approve=a["approve"],
            comment=a.get("comment", ""),
            at=a.get("at", ""),
            approver_id=a.get("approver_id", ""),
            role=a.get("role", ""),
            ticket_id=a.get("ticket_id", ""),
            assertion_id=a.get("assertion_id", ""),
        )
        for a in d.get("approvals", [])
    ]
    return case
