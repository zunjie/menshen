"""三级闸口：签名身份断言、角色矩阵、票数、SLA 与超时默认保守策略。

整改 R-MS-01 及后续遗留边界收敛：
- 审批人不再是调用方自填的自由文本姓名，而是由 ApprovalAuthority（模拟 SSO + 工单系统）
  签发的 ApproverIdentity 断言，绑定 subject / role / ticket_id / intent_id / 有效期 / nonce；
- 断言签名由本地 HMAC 改为非对称 Ed25519（RFC 8032）：签发方持私钥，验签方只持可信公钥集
  （PublicKeyVerifier / KeyStore，见 signing.py）；未知、吊销或算法不符的 key_id 一律拒绝；
- 工单号与工单系统绑定：签发前通过 TicketSystem.check_binding() 核验工单存在、状态可用且
  案件 / 审批主体 / 角色三方一致，验签时可按配置再次复检（见 tickets.py）；
- apply_vote 逐项校验：验签、有效期、意图绑定、角色授权、送审人回避、原审审批人回避（申诉）、
  同一主体不可重复投票、L3 需不同角色且含 security_lead。

生产环境由 SSO/工单系统持有私钥并签发断言，门神只配置可信公钥（trusted_keys.json）
与工单系统地址（HttpTicketClient），Gatekeeper 通过 verifier= 只注入公钥验签器。
"""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

from . import signing
from .models import Approval, AuditCase, Level, Status
from .signing import KeyStore, SignatureError
from .tickets import LocalTicketRegistry, TicketError, TicketSystem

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
MAX_IDENTITY_TTL_MINUTES = 120
CLOCK_SKEW_SECONDS = 300
DEFAULT_ISSUER = "sso-ticket-system"


class ApprovalError(RuntimeError):
    pass


@dataclass(frozen=True)
class ApproverIdentity:
    """审批身份断言：字段由签发方私钥签名，调用方不可自填。"""

    subject: str
    display_name: str
    role: str
    ticket_id: str
    intent_id: str
    issued_at: str
    expires_at: str
    nonce: str
    signature: str = ""
    issuer: str = ""
    key_id: str = ""
    alg: str = signing.ALG

    def signing_payload(self) -> str:
        payload = asdict(self)
        payload.pop("signature", None)
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)

    @property
    def assertion_id(self) -> str:
        return hashlib.sha256(self.signing_payload().encode("utf-8")).hexdigest()[:16]


class PublicKeyVerifier:
    """仅持公钥的审批身份验签器（不含任何签发私钥）。"""

    def __init__(
        self,
        store: KeyStore,
        issuer: str = DEFAULT_ISSUER,
        ticket_system: TicketSystem | None = None,
        *,
        max_ttl_minutes: int = MAX_IDENTITY_TTL_MINUTES,
        clock_skew_seconds: int = CLOCK_SKEW_SECONDS,
    ):
        if not isinstance(store, KeyStore):
            raise ApprovalError("验签器必须基于可信公钥集初始化")
        self.store = store
        self.issuer = issuer
        self.tickets = ticket_system
        self.max_ttl_minutes = max_ttl_minutes
        self.clock_skew_seconds = clock_skew_seconds

    @property
    def ticket_source(self) -> str:
        return self.tickets.source if self.tickets is not None else "not-configured"

    def verify(self, identity: ApproverIdentity, case_id: str, at: str) -> None:
        if not isinstance(identity, ApproverIdentity):
            raise ApprovalError("审批人必须是已认证签名的身份断言，禁止以自由文本姓名审批")
        if identity.alg != signing.ALG:
            raise ApprovalError(f"审批身份断言验签失败（不支持的签名算法: {identity.alg}）")
        if not identity.signature or not identity.key_id:
            raise ApprovalError("审批身份断言验签失败（缺少签名或 key_id）")
        try:
            self.store.verify(identity.key_id, identity.signing_payload(), identity.signature)
        except SignatureError as exc:
            raise ApprovalError(f"审批身份断言验签失败（签名被伪造或字段被篡改）: {exc}") from exc
        if self.issuer and identity.issuer != self.issuer:
            raise ApprovalError("审批身份断言签发方不受信任")
        if identity.intent_id != case_id:
            raise ApprovalError("审批身份断言未绑定本案（intent_id 不匹配）")
        if not identity.ticket_id:
            raise ApprovalError("审批身份断言缺少工单绑定")
        if identity.role not in ALL_ROLES:
            raise ApprovalError(f"未知审批角色: {identity.role}")
        try:
            issued = datetime.fromisoformat(identity.issued_at)
            expires = datetime.fromisoformat(identity.expires_at)
            now = datetime.fromisoformat(at)
        except ValueError as exc:
            raise ApprovalError("审批时间或断言有效期格式非法") from exc
        if now >= expires:
            raise ApprovalError("审批身份断言已过期")
        if issued > now + timedelta(seconds=self.clock_skew_seconds):
            raise ApprovalError("审批身份断言签发时间晚于当前时间（时钟异常或伪造）")
        if expires <= issued:
            raise ApprovalError("审批身份断言有效期非法（到期时间不晚于签发时间）")
        if (expires - issued).total_seconds() > self.max_ttl_minutes * 60:
            raise ApprovalError(f"审批身份断言有效期超过上限 {self.max_ttl_minutes} 分钟")
        if self.tickets is not None:
            try:
                self.tickets.check_binding(identity.ticket_id, case_id, identity.subject, identity.role)
            except TicketError as exc:
                raise ApprovalError(f"工单校验失败：{exc}") from exc


class ApprovalAuthority:
    """可信身份签发方（模拟 SSO + 工单系统）：持私钥签发，验签只依赖可信公钥集。

    - 不传任何参数时使用进程内缓存的演示密钥 + 本地工单登记簿（auto_register，dev_mode=True）；
    - 生产/联调：传入 private_key（或 key_path）与 HttpTicketClient / 严格本地登记簿，
      并把导出的 trusted_keys.json 交给验签方（Gatekeeper 只注入 PublicKeyVerifier）。
    """

    def __init__(
        self,
        key: bytes | None = None,
        key_path: str | Path | None = None,
        ttl_minutes: int = IDENTITY_TTL_MINUTES,
        *,
        issuer: str = DEFAULT_ISSUER,
        ticket_system: TicketSystem | None = None,
        trusted_keys: KeyStore | str | Path | None = None,
        private_key: dict | None = None,
    ):
        if key is not None:
            if len(bytes(key)) != 32:
                raise ApprovalError("私钥种子必须为 32 字节")
            private_key = signing.generate_keypair(bytes(key))
        if private_key is None and key_path is not None:
            path = Path(key_path)
            if path.exists():
                try:
                    private_key = signing.load_private_key(path)
                except (OSError, ValueError, json.JSONDecodeError, SignatureError) as exc:
                    raise ApprovalError(f"签发私钥不可读: {exc}") from exc
            else:
                private_key = signing.generate_keypair()
                signing.save_private_key(path, private_key)
        dev_key = False
        if private_key is None:
            private_key = signing.dev_keypair()
            dev_key = True
        try:
            signing.sign_bytes(private_key, b"probe")  # 校验私钥格式与公私钥匹配
        except SignatureError as exc:
            raise ApprovalError(f"签发私钥非法: {exc}") from exc
        self._private = private_key
        self.key_id: str = private_key.get("key_id") or signing.public_of(private_key)["key_id"]
        self.issuer = issuer
        self.ttl_minutes = ttl_minutes
        if trusted_keys is None:
            store = KeyStore.from_key(private_key)
        elif isinstance(trusted_keys, KeyStore):
            store = trusted_keys
        else:
            try:
                store = KeyStore.load(trusted_keys)
            except (OSError, ValueError, json.JSONDecodeError, SignatureError) as exc:
                raise ApprovalError(f"可信公钥集不可读: {exc}") from exc
        if store.get(self.key_id) is None:
            store.add(signing.public_of(private_key), issuer=issuer)
        self._store = store
        dev_tickets = ticket_system is None
        self.tickets: TicketSystem = ticket_system if ticket_system is not None else LocalTicketRegistry(auto_register=True)
        self.ticket_source = self.tickets.source
        self.dev_mode = dev_key or dev_tickets
        self.verifier = PublicKeyVerifier(store, issuer=issuer, ticket_system=self.tickets)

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
        clean_subject = str(subject).strip() if subject is not None else ""
        if not clean_subject:
            raise ApprovalError("签发身份断言须提供唯一 subject")
        if role not in ALL_ROLES:
            raise ApprovalError(f"未知审批角色: {role}")
        if not ticket_id:
            raise ApprovalError("签发身份断言须绑定工单号 ticket_id")
        if not case_id:
            raise ApprovalError("签发身份断言须绑定案件号 intent_id")
        try:
            self.tickets.check_binding(str(ticket_id), str(case_id), clean_subject, role)
        except TicketError as exc:
            raise ApprovalError(f"工单校验失败：{exc}") from exc
        now = datetime.now()
        ttl = self.ttl_minutes if ttl_minutes is None else ttl_minutes
        if ttl > MAX_IDENTITY_TTL_MINUTES:
            raise ApprovalError(f"身份断言有效期不得超过 {MAX_IDENTITY_TTL_MINUTES} 分钟")
        ident = ApproverIdentity(
            subject=clean_subject,
            display_name=display_name or clean_subject,
            role=role,
            ticket_id=str(ticket_id),
            intent_id=str(case_id),
            issued_at=now.isoformat(timespec="seconds"),
            expires_at=(now + timedelta(minutes=ttl)).isoformat(timespec="seconds"),
            nonce=secrets.token_hex(8),
            issuer=self.issuer,
            key_id=self.key_id,
            alg=signing.ALG,
        )
        return replace(ident, signature=signing.sign_payload(self._private, ident.signing_payload()))

    def verify(self, identity: ApproverIdentity, case_id: str, at: str) -> None:
        self.verifier.verify(identity, case_id, at)

    def public_keys(self) -> list[dict]:
        return self._store.public_keys()

    def export_public_keys(self, path: str | Path) -> Path:
        """导出可信公钥集（可安全交给验签方；不含私钥）。"""
        return self._store.save(path)

    def make_verifier(self, *, check_ticket: bool = True) -> PublicKeyVerifier:
        """构造只含公钥的验签器；check_ticket=False 时不复检工单状态。"""
        return PublicKeyVerifier(self._store, issuer=self.issuer, ticket_system=self.tickets if check_ticket else None)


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
    authority: ApprovalAuthority | PublicKeyVerifier,
    identity: ApproverIdentity,
    approve: bool,
    comment: str,
    at: str,
) -> bool:
    """登记一票审批。返回 True 表示该案已可结束（通过或否决），False 表示仍待审批。"""
    if case.status is not Status.PENDING_APPROVAL or case.level is None:
        raise ApprovalError(f"案件 {case.case_id} 当前状态 {case.status.value} 不在待审批")

    # 1) 身份断言校验：验签（仅公钥）、有效期、意图绑定、工单绑定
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
