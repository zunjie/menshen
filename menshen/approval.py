"""三级闸口：签名身份断言、角色矩阵、票数、SLA 与超时默认保守策略。

整改 R-MS-01：审批人不再是调用方自填的自由文本姓名，而是由 ApprovalAuthority
（模拟 SSO/工单系统）签发的 ApproverIdentity 断言。断言绑定：
subject（唯一身份）、role（角色）、ticket_id（工单）、intent_id（案件号）、
issued_at/expires_at（短期有效）、nonce，并用 HMAC-SHA256 签名防篡改。
apply_vote 逐项校验：验签、有效期、意图绑定、角色授权、送审人回避、
原审审批人回避（申诉）、同一主体不可重复投票、L3 需不同角色且含 security_lead。

生产环境将 ApprovalAuthority 换成 SSO/工单系统的非对称签名，Gatekeeper 仅持验签公钥。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

from .models import Approval, AuditCase, Level, Status

REQUIRED_APPROVERS: dict[Level, int] = {Level.L2: 1, Level.L3: 2}
APPEAL_MIN_APPROVERS = 2  # 申诉重审至少双人复核
SLA_HOURS: dict[Level, float] = {Level.L2: 4.0}  # L3 无超时自动处置，只能人工推进
ROLE_MATRIX: dict[Level, frozenset[str]] = {
    Level.L2: frozenset({"compliance_reviewer", "security_lead"}),
    Level.L3: frozenset({"compliance_reviewer", "security_lead", "dpo"}),
}
ALL_ROLES: frozenset[str] = frozenset().union(*ROLE_MATRIX.values())
L3_REQUIRED_ROLE = "security_lead"
IDENTITY_TTL_MINUTES = 30


class ApprovalError(RuntimeError):
    pass


@dataclass(frozen=True)
class ApproverIdentity:
    """审批身份断言：字段由签发方签名，调用方不可自填。"""

    subject: str
    display_name: str
    role: str
    ticket_id: str
    intent_id: str
    issued_at: str
    expires_at: str
    nonce: str
    signature: str = ""

    def signing_payload(self) -> str:
        payload = asdict(self)
        payload.pop("signature", None)
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)

    @property
    def assertion_id(self) -> str:
        return hashlib.sha256(self.signing_payload().encode("utf-8")).hexdigest()[:16]


class ApprovalAuthority:
    """可信身份签发/验签方（骨架内用 HMAC 模拟 SSO + 工单系统）。"""

    def __init__(
        self,
        key: bytes | None = None,
        key_path: str | Path | None = None,
        ttl_minutes: int = IDENTITY_TTL_MINUTES,
    ):
        if key is not None:
            self._key = bytes(key)
        elif key_path is not None:
            path = Path(key_path)
            if path.exists():
                self._key = bytes.fromhex(path.read_text(encoding="utf-8").strip())
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                self._key = secrets.token_bytes(32)
                path.write_text(self._key.hex(), encoding="utf-8")
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
        else:
            self._key = secrets.token_bytes(32)
        if len(self._key) < 32:
            raise ApprovalError("身份断言签名密钥长度不得少于 32 字节")
        self.ttl_minutes = ttl_minutes

    def _sign(self, payload: str) -> str:
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def issue(
        self,
        subject: str,
        role: str,
        ticket_id: str,
        case_id: str,
        display_name: str = "",
        ttl_minutes: int | None = None,
    ) -> ApproverIdentity:
        """签发与单案绑定的短期审批身份断言（生产由 SSO/工单系统完成）。"""
        if not subject or not str(subject).strip():
            raise ApprovalError("签发身份断言须提供唯一 subject")
        if role not in ALL_ROLES:
            raise ApprovalError(f"未知审批角色: {role}")
        if not ticket_id:
            raise ApprovalError("签发身份断言须绑定工单号 ticket_id")
        if not case_id:
            raise ApprovalError("签发身份断言须绑定案件号 intent_id")
        now = datetime.now()
        ttl = self.ttl_minutes if ttl_minutes is None else ttl_minutes
        ident = ApproverIdentity(
            subject=str(subject).strip(),
            display_name=display_name or str(subject).strip(),
            role=role,
            ticket_id=str(ticket_id),
            intent_id=str(case_id),
            issued_at=now.isoformat(timespec="seconds"),
            expires_at=(now + timedelta(minutes=ttl)).isoformat(timespec="seconds"),
            nonce=secrets.token_hex(8),
        )
        return replace(ident, signature=self._sign(ident.signing_payload()))

    def verify(self, identity: ApproverIdentity, case_id: str, at: str) -> None:
        if not isinstance(identity, ApproverIdentity):
            raise ApprovalError("审批人必须是已认证签名的身份断言，禁止以自由文本姓名审批")
        if not identity.signature or not hmac.compare_digest(
            self._sign(identity.signing_payload()), identity.signature
        ):
            raise ApprovalError("审批身份断言验签失败（签名被伪造或字段被篡改）")
        if identity.intent_id != case_id:
            raise ApprovalError("审批身份断言未绑定本案（intent_id 不匹配）")
        if not identity.ticket_id:
            raise ApprovalError("审批身份断言缺少工单绑定")
        if identity.role not in ALL_ROLES:
            raise ApprovalError(f"未知审批角色: {identity.role}")
        try:
            expires = datetime.fromisoformat(identity.expires_at)
            now = datetime.fromisoformat(at)
        except ValueError as exc:
            raise ApprovalError("审批时间或断言有效期格式非法") from exc
        if now >= expires:
            raise ApprovalError("审批身份断言已过期")


def required_approvers(case: AuditCase) -> int:
    if case.level is None or case.level not in REQUIRED_APPROVERS:
        raise ApprovalError("案件未定级或等级无审批配置")
    base = REQUIRED_APPROVERS[case.level]
    if case.appeal_count > 0:
        return max(base, APPEAL_MIN_APPROVERS)
    return base


def deadline(case: AuditCase) -> datetime | None:
    if case.level is None or case.level not in SLA_HOURS or case.pending_since is None:
        return None
    return datetime.fromisoformat(case.pending_since) + timedelta(hours=SLA_HOURS[case.level])


def apply_vote(
    case: AuditCase,
    authority: ApprovalAuthority,
    identity: ApproverIdentity,
    approve: bool,
    comment: str,
    at: str,
) -> bool:
    """登记一票审批。返回 True 表示该案已可结束（通过或否决），False 表示仍待审批。"""
    if case.status is not Status.PENDING_APPROVAL or case.level is None:
        raise ApprovalError(f"案件 {case.case_id} 当前状态 {case.status.value} 不在待审批")

    # 1) 身份断言校验：签名、有效期、意图绑定、工单绑定
    authority.verify(identity, case.case_id, at)

    # 2) 利益冲突与重复表决
    if identity.subject == case.submitted_by:
        raise ApprovalError("送审人不得审批本人送审的案件")
    if identity.subject in case.recused_approvers:
        raise ApprovalError("原审审批人须回避申诉重审，请更换审批人")
    if any(a.approver_id == identity.subject for a in case.approvals):
        raise ApprovalError(f"审批人 {identity.subject} 已对该案件投票，不可重复")

    # 3) 角色授权与 L3 双人异角色要求
    allowed = ROLE_MATRIX[case.level]
    if identity.role not in allowed:
        raise ApprovalError(f"角色 {identity.role} 无权审批 {case.level.value} 案件")
    if case.level is Level.L3 and any(a.role == identity.role for a in case.approvals):
        raise ApprovalError("L3 双人复核须由不同角色审批人完成")

    vote = Approval(
        approver=identity.display_name,
        approve=approve,
        comment=comment,
        at=at,
        approver_id=identity.subject,
        role=identity.role,
        ticket_id=identity.ticket_id,
        assertion_id=identity.assertion_id,
    )
    needed = required_approvers(case)

    if approve:
        prospective = case.approvals + [vote]
        if case.level is Level.L3 and len(prospective) >= needed:
            if not any(a.role == L3_REQUIRED_ROLE for a in prospective):
                raise ApprovalError("L3 双人复核至少一名审批人须为 security_lead")

    case.approvals.append(vote)
    if not approve:
        return True
    return len(case.approvals) >= needed
