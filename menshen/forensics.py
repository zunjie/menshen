"""按角色的短时解密取证通道。

边界收敛（原“证据原文/脱敏仅落库前清洗 + 报告前再清洗”）：
- 证据原文在台账/报告/快照中始终是“落库前清洗 + 报告前再清洗”的脱敏形态；
  需要查看**送审原件**时，必须经本通道按角色申请短时解密授权；
- 角色白名单（默认：取证调查员 180s / 安全负责人 120s / 合规复核人 60s）决定是否允许、
  最大有效期与可见范围（``submission``=送审全量证据含附件与元数据，``evidence``=样本文本）；
- 授权经 ``SubmissionStore`` 以 ``purpose="forensic"`` + ``role`` 绑定签发，一次性消费后
  立即作废；租约到期后内存中的明文自动清空，任何读取都失败（fail closed）；
- 全程在台账留痕（``FORENSIC_ACCESS_GRANTED`` / ``FORENSIC_ACCESS_DENIED`` /
  ``FORENSIC_DECRYPT_FAILED`` / ``FORENSIC_ACCESS_CLOSED``），事件只记角色、主体、理由、
  授权号、对象号与期限，**不记原文、不记明文摘要之外的内容**；
- 本通道不改变既有脱敏链路：报告与审批视图仍只展示脱敏后的内容。
"""
from __future__ import annotations

import json
from typing import Any, Callable, Mapping

from .ledger import Ledger
from .models import Submission
from .vault import ForensicAccessError, ReadGrant, SubmissionStore, VaultError

# 角色 → 最大授权有效期与可见范围
FORENSIC_ROLE_POLICY: dict[str, dict[str, Any]] = {
    "forensics_investigator": {"max_ttl_seconds": 180, "scope": "submission"},
    "security_lead": {"max_ttl_seconds": 120, "scope": "submission"},
    "compliance_reviewer": {"max_ttl_seconds": 60, "scope": "evidence"},
}


def describe_roles(roles: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    source = roles if roles is not None else FORENSIC_ROLE_POLICY
    return {role: {"max_ttl_seconds": int(cfg["max_ttl_seconds"]), "scope": str(cfg["scope"])} for role, cfg in source.items()}


def _evidence_items(case_id: str, submission: Submission) -> dict[str, tuple[str, str]]:
    """按与取证员一致的编号规则重建证据视图（不写入全局隔离区）。"""
    items: dict[str, tuple[str, str]] = {}
    seq = 0
    for text in submission.samples:
        seq += 1
        items[f"{case_id}-EV{seq:02d}"] = ("sample_text", text)
    for name, content in submission.documents.items():
        seq += 1
        items[f"{case_id}-EV{seq:02d}"] = (str(name), content)
    seq += 1
    items[f"{case_id}-EV{seq:02d}"] = (
        "metadata",
        json.dumps(submission.metadata, ensure_ascii=False, sort_keys=True),
    )
    return items


class ForensicLease:
    """一次短时解密取证租约：内存持有明文，关闭/过期即清空。"""

    def __init__(
        self,
        *,
        channel: "ForensicChannel",
        grant: ReadGrant,
        case_id: str,
        actor: str,
        role: str,
        reason: str,
        scope: str,
        expires_ts: float,
        items: dict[str, tuple[str, str]],
    ):
        self._channel = channel
        self.grant = grant
        self.case_id = case_id
        self.actor = actor
        self.role = role
        self.reason = reason
        self.scope = scope
        self._expires_ts = expires_ts
        self._opened_at = channel.clock()
        self._items: dict[str, tuple[str, str]] | None = items
        self._closed = False

    def __repr__(self) -> str:  # 不泄露明文
        state = "closed" if self._closed else "open"
        return f"ForensicLease(case_id={self.case_id!r}, role={self.role!r}, grant_id={self.grant.grant_id!r}, state={state})"

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def remaining_seconds(self) -> int:
        return max(0, int(self._expires_ts - self._channel.clock()))

    def _ensure_open(self) -> dict[str, tuple[str, str]]:
        if self._closed or self._items is None:
            raise ForensicAccessError("取证授权已关闭")
        if self._channel.clock() >= self._expires_ts:
            self.close(reason="expired")
            raise ForensicAccessError("取证授权已过期，明文已清除")
        return self._items

    def _allowed(self, kind: str) -> bool:
        if self.scope == "submission":
            return True
        return kind == "sample_text"

    def evidence_ids(self) -> list[str]:
        items = self._ensure_open()
        return [eid for eid, (kind, _) in items.items() if self._allowed(kind)]

    def text(self, evidence_id: str) -> str:
        items = self._ensure_open()
        entry = items.get(str(evidence_id))
        if entry is None:
            raise ForensicAccessError("证据编号不存在")
        kind, content = entry
        if not self._allowed(kind):
            raise ForensicAccessError(f"当前角色 {self.role} 的取证范围不包含类型 {kind}")
        return content

    def evidence_texts(self) -> dict[str, str]:
        items = self._ensure_open()
        return {eid: content for eid, (kind, content) in items.items() if self._allowed(kind)}

    def close(self, *, reason: str = "closed") -> None:
        if self._closed:
            return
        self._closed = True
        self._items = None
        self._channel._audit(  # noqa: SLF001 - 同一模块协作
            "FORENSIC_ACCESS_CLOSED",
            self.case_id,
            self.actor,
            {
                "grant_id": self.grant.grant_id,
                "role": self.role,
                "reason": reason,
                "duration_seconds": max(0.0, round(self._channel.clock() - self._opened_at, 3)),
            },
        )

    def __enter__(self) -> "ForensicLease":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class ForensicChannel:
    """按角色签发短时一次性解密授权并返回受控租约。"""

    def __init__(
        self,
        store: SubmissionStore,
        ledger: Ledger,
        *,
        roles: Mapping[str, Mapping[str, Any]] | None = None,
        clock: Callable[[], float] | None = None,
    ):
        if ledger is None:
            raise ForensicAccessError("取证通道必须绑定台账以留存访问审计事件")
        self.store = store
        self.ledger = ledger
        self.roles: dict[str, dict[str, Any]] = {
            role: {"max_ttl_seconds": int(cfg["max_ttl_seconds"]), "scope": str(cfg["scope"])}
            for role, cfg in (roles if roles is not None else FORENSIC_ROLE_POLICY).items()
        }
        for role, cfg in self.roles.items():
            if not isinstance(cfg.get("max_ttl_seconds"), int) or not (0 < cfg["max_ttl_seconds"] <= 900):
                raise ForensicAccessError(f"角色 {role} 的最大有效期须在 (0, 900] 秒内")
            if cfg.get("scope") not in ("submission", "evidence"):
                raise ForensicAccessError(f"角色 {role} 的取证范围只能为 submission 或 evidence")
        self._clock = clock or store.clock

    @property
    def clock(self) -> Callable[[], float]:
        return self._clock

    def _audit(self, event_type: str, case_id: str, actor: str, payload: dict[str, Any]) -> None:
        self.ledger.append(str(case_id), actor or "forensics", event_type, payload)

    def _deny(self, case_id: str, actor: str, role: str, reason: str, error: str) -> None:
        self._audit(
            "FORENSIC_ACCESS_DENIED",
            case_id,
            actor or "forensics",
            {"role": role, "reason": reason[:200], "error": error[:200]},
        )
        raise ForensicAccessError(error)

    def open(
        self,
        case_id: str,
        *,
        actor: str,
        role: str,
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ForensicLease:
        """申请并消费一次性解密授权，返回租约；任何不满足条件一律拒绝并留痕。"""
        case_id_s = str(case_id or "").strip()
        actor_s = str(actor or "").strip()
        role_s = str(role or "").strip()
        reason_s = str(reason or "").strip()
        if not case_id_s:
            self._deny(case_id_s, actor_s, role_s, reason_s, "缺少案件号")
        policy = self.roles.get(role_s)
        if policy is None:
            self._deny(case_id_s, actor_s, role_s, reason_s, f"角色 {role_s or '(空)'} 无短时解密取证权限")
        if not actor_s:
            self._deny(case_id_s, actor_s, role_s, reason_s, "缺少调用主体")
        if not reason_s:
            self._deny(case_id_s, actor_s, role_s, reason_s, "缺少取证理由")
        max_ttl = int(policy["max_ttl_seconds"])
        ttl = max_ttl if ttl_seconds is None else ttl_seconds
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not (0 < ttl <= max_ttl):
            self._deny(case_id_s, actor_s, role_s, reason_s, f"有效期须为 1~{max_ttl} 秒的整数（角色 {role_s} 上限）")
        try:
            grant = self.store.issue_grant(
                case_id_s,
                actor=actor_s,
                purpose="forensic",
                ttl_seconds=ttl,
                role=role_s,
            )
        except VaultError as exc:
            self._deny(case_id_s, actor_s, role_s, reason_s, f"无法签发读取授权: {exc}")
        expires_ts = self._clock() + ttl
        self._audit(
            "FORENSIC_ACCESS_GRANTED",
            case_id_s,
            actor_s,
            {
                "grant_id": grant.grant_id,
                "object_id": grant.object_id,
                "role": role_s,
                "scope": policy["scope"],
                "ttl_seconds": ttl,
                "expires_at": grant.expires_at,
                "reason": reason_s[:200],
            },
        )
        try:
            submission = self.store.get(grant)
        except VaultError as exc:
            self._audit(
                "FORENSIC_DECRYPT_FAILED",
                case_id_s,
                actor_s,
                {"grant_id": grant.grant_id, "role": role_s, "error": str(exc)[:200]},
            )
            raise ForensicAccessError(f"送审原件解密失败: {exc}") from exc
        items = _evidence_items(case_id_s, submission)
        return ForensicLease(
            channel=self,
            grant=grant,
            case_id=case_id_s,
            actor=actor_s,
            role=role_s,
            reason=reason_s,
            scope=str(policy["scope"]),
            expires_ts=expires_ts,
            items=items,
        )
