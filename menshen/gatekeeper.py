"""门神主控：接件 → 校验 → 取证 → 检测 → 定级 → 分流到三级闸口 → 留痕。

整改：
- R-MS-05：入口 schema 校验失败进入 FAILED 终态（VALIDATION_ERROR），run() 顶层兜底
  任何未预期异常也落 FAILED + CASE_FAILED，不向调用方抛出、不留在中间状态。
- R-MS-08：判官调用前做预算/限流预检（BudgetExceeded → 转人工），请求超长截断并留痕。
- R-MS-09：样本注入检测命中即标记并强制 L2 人工复核，规则事实层独立保留。

遗留边界收敛（本轮）：
- 送审材料持久化：submit 校验通过后把送审原件加密写入 SubmissionStore（仅台账记对象号与摘要）；
  结案后释放内存中的送审批次；进程重启或申诉/重审时，按需申请短时一次性读取授权恢复原件并留痕
  （SUBMISSION_STORED / SUBMISSION_RESTORED / SUBMISSION_RESTORE_FAILED），恢复失败 fail closed；
- 审批验签只注入公钥：投票路径使用 `self._verifier`（PublicKeyVerifier，不含私钥），
  `authority` 仅保留给演示/测试签发；生产构造 `Gatekeeper(..., verifier=...)` 不传任何私钥；
- 并发与幂等：approve/reject/appeal/run 全程持案件级互斥锁（跨进程，见 Ledger.acquire_case_lock），
  并支持幂等键（相同键 + 相同请求返回同一结果，键冲突拒绝），重复请求记 IDEMPOTENT_REPLAY 事件；
- 生产门禁：require_production_ready=True 时要求规则/条款完成法务复核且检测配置已按业务语料校准，
  否则拒绝启动；默认模式下在案件备注与 CASE_GRADED 事件中标注规则库待复核状态。
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from . import agents, approval, injection, policy, rules_review
from .approval import ApprovalAuthority, ApproverIdentity
from .budget import BudgetExceeded, CallBudget
from .inputs import validate_submission
from .ledger import ConcurrencyError, IdempotencyError, Ledger, now_iso
from .models import AuditCase, Decision, Disposition, Gate, Level, Status, Submission, submission_to_dict
from .provider_lock import ProviderTrustError, verify_provider
from .providers import LLMProvider, LLMTimeout
from .roles import Collector, Scribe, build_request, estimate_tokens, parse_model_output, validate_findings
from .vault import DEFAULT_GRANT_TTL_SECONDS, MAX_GRANT_TTL_SECONDS, SubmissionStore, VaultError, EvidenceVault

GATE_PREFIX = {
    Gate.CORPUS_INTAKE: "COR",
    Gate.MODEL_RELEASE: "MOD",
    Gate.INFERENCE_EGRESS: "EGR",
}
CASE_LOCK_TTL_SECONDS = 30.0


class GatekeeperError(RuntimeError):
    pass


def _fingerprint(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


class Gatekeeper:
    actor = "gatekeeper"

    def __init__(
        self,
        ledger: Ledger,
        provider: LLMProvider,
        out_dir: str | Path,
        authority: ApprovalAuthority | None = None,
        budget: CallBudget | None = None,
        *,
        verifier: Any = None,
        submission_store: SubmissionStore | None = None,
        grant_ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        anchor_store: Any = None,
        require_production_ready: bool = False,
    ):
        self.ledger = ledger
        # R-MS-11：默认 provider 必须在供应链白名单内，否则拒绝启动（fail closed）
        verify_provider(provider)
        # R-MS-02：角色边界自检，违规即拒绝启动
        violations = agents.check_separation()
        if violations:
            raise GatekeeperError("角色权限边界违规: " + "；".join(violations))
        self.provider = provider
        self.collector = Collector()
        self.out_dir = Path(out_dir)
        self.scribe = Scribe(self.out_dir)
        # 原始样本只存于内存隔离区，不随审计单/快照/台账流转
        self.vault = EvidenceVault()
        # 送审原件加密对象存储（受控持久化，短时一次性授权按需读取）
        self.submission_store = submission_store or SubmissionStore(self.out_dir / "vault")
        if not isinstance(grant_ttl_seconds, int) or isinstance(grant_ttl_seconds, bool) or not (0 < grant_ttl_seconds <= MAX_GRANT_TTL_SECONDS):
            raise GatekeeperError(f"读取授权有效期须为 1~{MAX_GRANT_TTL_SECONDS} 秒的整数")
        self.grant_ttl_seconds = grant_ttl_seconds
        self.anchor_store = anchor_store
        # 规则/条款复核台账与生产门禁
        try:
            self.review_book = rules_review.load_review()
        except rules_review.RulesReviewError as exc:
            raise GatekeeperError(f"规则复核台账非法: {exc}") from exc
        if require_production_ready:
            readiness = rules_review.production_readiness(self.review_book)
            if not readiness["ok"]:
                raise GatekeeperError("生产门禁未通过：" + "；".join(readiness["issues"]))
        self.require_production_ready = require_production_ready
        # 审批身份：签发方（演示/测试用）与只含公钥的验签器分离
        if authority is None and verifier is None:
            authority = ApprovalAuthority()
        self.authority = authority
        if verifier is not None:
            self._verifier = verifier
        elif authority is not None and hasattr(authority, "make_verifier"):
            self._verifier = authority.make_verifier()
        else:
            self._verifier = authority
        # R-MS-08：调用预算与限流（默认每日 20 万 token）
        self.budget = budget or CallBudget()
        self._submissions: dict[str, Submission] = {}
        self._cases: dict[str, AuditCase] = {}
        self._local = threading.local()

    # ---------- 入口 ----------

    def submit(self, gate: Gate, submission: Submission, *, idempotency_key: str | None = None) -> AuditCase:
        op = "case.submit"
        fingerprint = _fingerprint(
            {"gate": gate.value if isinstance(gate, Gate) else str(gate), "submission": self._submission_fingerprint(submission)}
        )
        replay = self._idem_lookup(op, idempotency_key, self.actor, fingerprint)
        if replay is not None:
            return self._replay_case(replay["case_id"], op, idempotency_key)
        gate_ok = isinstance(gate, Gate)
        prefix = GATE_PREFIX.get(gate, "ERR") if gate_ok else "ERR"
        case = AuditCase(
            case_id=self.ledger.next_case_id(prefix),
            gate=gate if gate_ok else Gate.CORPUS_INTAKE,
            subject_id=getattr(submission, "subject_id", ""),
            subject_name=getattr(submission, "subject_name", ""),
            submitted_by=getattr(submission, "submitted_by", ""),
            created_at=now_iso(),
        )
        self._cases[case.case_id] = case
        self._event(case, self.actor, "CASE_RECEIVED", {"gate": case.gate.value, "subject": str(case.subject_id)[:80]})
        problems = validate_submission(gate, submission)
        if problems:
            self._fail(case, "VALIDATION_ERROR", "；".join(problems))
            self._idem_store(op, idempotency_key, self.actor, fingerprint, {"case_id": case.case_id})
            return case
        self._save(case)
        # 送审原件加密落盘；失败则 fail closed（没有可恢复原件不允许进入流程）
        try:
            stored = self.submission_store.put(case.case_id, submission)
        except VaultError as exc:
            self._fail(case, "SUBMISSION_STORE_FAILED", f"送审材料加密存储失败: {exc}")
            self._idem_store(op, idempotency_key, self.actor, fingerprint, {"case_id": case.case_id})
            return case
        self._submissions[case.case_id] = submission
        self._event(
            case,
            self.actor,
            "SUBMISSION_STORED",
            {
                "object_id": stored["object_id"],
                "plaintext_sha256": stored["plaintext_sha256"],
                "ciphertext_sha256": stored["ciphertext_sha256"],
                "bytes": stored["bytes"],
                "key_id": stored["key_id"],
                "alg": stored["alg"],
            },
        )
        self._save(case)
        self._idem_store(op, idempotency_key, self.actor, fingerprint, {"case_id": case.case_id})
        return case

    def run(
        self,
        case: AuditCase,
        provider: LLMProvider | None = None,
        force_human: bool = False,
        *,
        idempotency_key: str | None = None,
        restore_purpose: str = "reaudit",
    ) -> AuditCase:
        if case.status is Status.FAILED:
            return case
        op = "case.run"
        fingerprint = _fingerprint(
            {"case_id": case.case_id, "provider": getattr(provider or self.provider, "name", "unknown"), "force_human": bool(force_human)}
        )
        replay = self._idem_lookup(op, idempotency_key, self.actor, fingerprint)
        if replay is not None:
            return self._replay_case(case.case_id, op, idempotency_key)
        try:
            guard = self._case_guard(case.case_id, "run")
            guard.__enter__()
        except GatekeeperError as exc:
            # 并发冲突不改变案件状态，交由调用方重试（持幂等键重试是安全的）
            raise GatekeeperError(f"案件 {case.case_id} 正在被其他操作处理，请稍后重试: {exc}") from exc
        try:
            current = self._load(case.case_id)
            case = current
            submission = self._submissions.get(case.case_id)
            if submission is None:
                submission = self._restore_submission(case, restore_purpose)
            if submission is None:
                result = self._fail(case, "SUBMISSION_UNAVAILABLE", "送审原件不在内存且无法从加密存储恢复，无法重新取证，转失败终态")
            else:
                problems = validate_submission(case.gate, submission)
                if problems:
                    result = self._fail(case, "VALIDATION_ERROR", "；".join(problems))
                else:
                    result = self._run(case, provider or self.provider, force_human, submission)
        except Exception as exc:  # noqa: BLE001 - 顶层兜底：任何异常都落明确失败终态，不向调用方抛
            result = self._fail(case, "CASE_FAILED", f"{type(exc).__name__}: {exc}")
        finally:
            guard.__exit__(None, None, None)
        self._idem_store(
            op,
            idempotency_key,
            self.actor,
            fingerprint,
            {"case_id": result.case_id, "status": result.status.value, "decision": result.decision.value if result.decision else None},
        )
        return result

    def _run(self, case: AuditCase, provider: LLMProvider, force_human: bool, submission: Submission) -> AuditCase:
        # 1. 取证（只读）：原文写入隔离区，审计单只拿摘要
        case.evidence = self.collector.collect(case.case_id, submission, self.vault)
        case.status = Status.EVIDENCED
        self._event(case, "collector", "EVIDENCE_COLLECTED", {"count": len(case.evidence)})
        self._save(case)

        # 2. 注入检测（纵深防御）：命中即标记，强制后续转人工
        flags = injection.scan_case(case, self.vault)
        if flags:
            case.injection_flags = flags
            case.requires_human = True
            case.notes.append(
                f"输入疑似提示注入（启发式规则库 {injection.PATTERN_VERSION}，共 {injection.PATTERN_COUNT} 组；可能存在漏报/误报），"
                "判官意见按低可信处理并强制转 L2 人工复核；模型引用将逐条与证据原文/脱敏文本核对（规则事实独立保留）"
            )
            self._event(
                case,
                "guard",
                "INJECTION_DETECTED",
                {
                    "count": len(flags),
                    "patterns": sorted({f["pattern"] for f in flags}),
                    "categories": sorted({f.get("category", "") for f in flags if f.get("category")}),
                    "severities": sorted({f.get("severity", "") for f in flags if f.get("severity")}),
                    "evidence_ids": sorted({f["evidence_id"] for f in flags}),
                    "pattern_version": injection.PATTERN_VERSION,
                    "pattern_count": injection.PATTERN_COUNT,
                },
            )

        # 3. 双轨检测：规则引擎在只读视图上定事实 + 判官模型给带引用的意见
        rule_findings = policy.run_rules(case, self.vault)
        self._event(case, self.actor, "RULES_EVALUATED", {"findings": len(rule_findings)})
        judge_findings = self._run_judge(case, provider, rule_findings)
        # 规则事实始终在前且独立，模型结论不得覆盖（R-MS-09 锁定）
        case.findings = rule_findings + judge_findings
        case.status = Status.ASSESSED
        self._event(
            case,
            self.actor,
            "ASSESSMENT_RECORDED",
            {
                "rule_findings": len(rule_findings),
                "judge_findings": len(judge_findings),
                "discarded": len(case.discarded_findings),
                "needs_corroboration": sum(1 for f in judge_findings if f.needs_corroboration),
                "injection_flags": len(case.injection_flags),
            },
        )
        self._save(case)

        # 4. 定级（规则表，不由模型定级）
        level, reasons = policy.grade(case, force_human=force_human)
        case.level = level
        case.status = Status.GRADED
        case.notes.extend(reasons)
        review_note = self._rules_review_note(rule_findings)
        if review_note and review_note not in case.notes:
            case.notes.append(review_note)
        review_info = self.review_book.rules_using([f.rule_id for f in rule_findings])
        self._event(
            case,
            self.actor,
            "CASE_GRADED",
            {
                "level": level.value,
                "reasons": "；".join(reasons),
                "rules_review_pending": len(review_info["pending_rules"]),
                "clauses_review_pending": len(review_info["pending_clauses"]),
                "production_ready": self.require_production_ready,
            },
        )
        self._save(case)

        # 5. 分流
        if level is Level.L1:
            decision = (
                Decision.AUTO_BLOCK
                if any(f.disposition is Disposition.AUTO_BLOCK for f in case.findings)
                else Decision.AUTO_PASS
            )
            case.decision = decision
            self._event(case, self.actor, "AUTO_DISPOSITION", {"decision": decision.value})
            self._close(case)
        else:
            case.status = Status.PENDING_APPROVAL
            case.pending_since = now_iso()
            self._event(
                case,
                self.actor,
                "APPROVAL_REQUESTED",
                {
                    "level": level.value,
                    "required_approvers": approval.required_approvers(case),
                    "sla_hours": approval.SLA_HOURS.get(level, "无自动超时"),
                },
            )
            self._save(case)
            self.scribe.write_approval_view(case)
        return case

    # ---------- 审批 ----------

    def approve(self, case_id: str, identity: ApproverIdentity, comment: str = "", *, idempotency_key: str | None = None) -> AuditCase:
        """登记通过票。identity 须为 ApprovalAuthority 签发且绑定本案的身份断言。"""
        return self._vote(case_id, identity, True, comment, idempotency_key)

    def reject(self, case_id: str, identity: ApproverIdentity, comment: str = "", *, idempotency_key: str | None = None) -> AuditCase:
        return self._vote(case_id, identity, False, comment, idempotency_key)

    def approval_view(
        self,
        case_id: str,
        *,
        include_model: bool = False,
        identity: ApproverIdentity | None = None,
        reason: str = "",
    ) -> str:
        """审批人视图文本：模型意见默认折叠封存，证据摘要与规则事实现行展示。

        ``include_model=True`` 时必须提供有效的签名身份断言与理由，由主控校验后记录
        ``APPROVAL_VIEW_EXPANDED`` 事件（主体/角色/工单/断言号/理由），实现受控展开留痕。
        """
        if not include_model:
            return self.scribe.render_approval_view(self._load(case_id))
        if not isinstance(identity, ApproverIdentity):
            raise GatekeeperError("展开模型意见须提供已认证签名的审批身份断言")
        if not str(reason or "").strip():
            raise GatekeeperError("展开模型意见须填写理由")
        with self._case_guard(case_id, "view"):
            case = self._load(case_id)
            verifier = getattr(self._verifier, "verify", None)
            if not callable(verifier):
                raise GatekeeperError("验签器不可用，无法受控展开模型意见")
            try:
                verifier(identity, case_id, now_iso())
            except Exception as exc:  # noqa: BLE001 - 任何验签失败都拒绝展开
                raise GatekeeperError(f"展开模型意见须持有效签名身份断言: {exc}") from exc
            reason_text = str(reason).strip()[:200]
            self._event(
                case,
                identity.subject,
                "APPROVAL_VIEW_EXPANDED",
                {
                    "approver_id": identity.subject,
                    "role": identity.role,
                    "ticket_id": identity.ticket_id,
                    "assertion_id": identity.assertion_id,
                    "key_id": identity.key_id,
                    "alg": identity.alg,
                    "reason": reason_text,
                },
            )
            self._save(case)
            viewer = {
                "subject": identity.subject,
                "role": identity.role,
                "ticket_id": identity.ticket_id,
                "assertion_id": identity.assertion_id,
                "reason": reason_text,
            }
            return self.scribe.render_approval_view(case, include_model=True, viewer=viewer)

    def _vote(self, case_id: str, identity: ApproverIdentity, approve: bool, comment: str, idempotency_key: str | None) -> AuditCase:
        if not isinstance(identity, ApproverIdentity):
            raise GatekeeperError("审批人必须是已认证签名的身份断言，禁止以自由文本姓名审批")
        op = "approval.approve" if approve else "approval.reject"
        fingerprint = _fingerprint(
            {"case_id": case_id, "approve": bool(approve), "assertion": identity.assertion_id, "subject": identity.subject, "comment": comment}
        )
        actor = identity.subject
        with self._case_guard(case_id, "vote"):
            replay = self._idem_lookup(op, idempotency_key, actor, fingerprint)
            if replay is not None:
                return self._replay_case(case_id, op, idempotency_key)
            case = self._load(case_id)
            if case.level is None:
                raise GatekeeperError(f"案件 {case_id} 尚未定级")
            try:
                done = approval.apply_vote(case, self._verifier, identity, approve, comment, now_iso())
            except approval.ApprovalError as exc:
                raise GatekeeperError(str(exc)) from exc
            self._event(
                case,
                identity.subject,
                "APPROVAL_VOTE",
                {
                    "approve": approve,
                    "comment": comment,
                    "approver_id": identity.subject,
                    "role": identity.role,
                    "ticket_id": identity.ticket_id,
                    "assertion_id": identity.assertion_id,
                    "key_id": identity.key_id,
                    "alg": identity.alg,
                    "progress": f"{len(case.approvals)}/{approval.required_approvers(case)}",
                },
            )
            self._save(case)
            if done:
                case.decision = Decision.HUMAN_APPROVE if approve else Decision.HUMAN_REJECT
                case.status = Status.APPROVED if approve else Status.REJECTED
                self._close(case)
            else:
                left = approval.required_approvers(case) - len(case.approvals)
                case.notes.append(f"审批进度 {len(case.approvals)}/{approval.required_approvers(case)}，还差 {left} 票")
                self._save(case)
                self.scribe.write_approval_view(case)
            self._idem_store(
                op,
                idempotency_key,
                actor,
                fingerprint,
                {"case_id": case_id, "status": case.status.value, "decision": case.decision.value if case.decision else None},
            )
            return case

    def tick_timeouts(self, now: datetime | None = None) -> list[AuditCase]:
        """L2 复核超时按默认保守策略驳回；L3 永不自动超时，只能人工推进。"""
        now = now or datetime.now()
        expired: list[AuditCase] = []
        for snapshot in self.ledger.all_cases():
            if snapshot.status is not Status.PENDING_APPROVAL or snapshot.level is not Level.L2:
                continue
            try:
                with self._case_guard(snapshot.case_id, "timeout"):
                    case = self._load(snapshot.case_id)
                    dl = approval.deadline(case)
                    if dl is not None and dl < now:
                        case.decision = Decision.TIMEOUT_BLOCK
                        case.notes.append("L2 复核超时，按默认保守策略驳回（不放行）")
                        ts = now.isoformat(timespec="seconds")
                        self._event(
                            case,
                            self.actor,
                            "APPROVAL_TIMEOUT_DEFAULT_BLOCK",
                            {"deadline": dl.isoformat(timespec="seconds")},
                            ts=ts,
                        )
                        self._close(case)
                        expired.append(case)
            except GatekeeperError:
                # 案件正被其他操作持有锁，本轮跳过，下次 tick 再处理
                continue
        return expired

    # ---------- 申诉 ----------

    def appeal(self, case_id: str, reason: str, *, idempotency_key: str | None = None) -> AuditCase:
        op = "case.appeal"
        actor = self.actor
        fingerprint = _fingerprint({"case_id": case_id, "reason": reason})
        with self._case_guard(case_id, "appeal"):
            replay = self._idem_lookup(op, idempotency_key, actor, fingerprint)
            if replay is not None:
                return self._replay_case(case_id, op, idempotency_key)
            case = self._load(case_id)
            appealable = {Decision.AUTO_BLOCK, Decision.HUMAN_REJECT, Decision.TIMEOUT_BLOCK}
            if case.status is not Status.CLOSED or case.decision not in appealable:
                raise GatekeeperError("仅已驳回或超时驳回并结案的案件可以申诉")
            case.appeal_count += 1
            case.appeal_reason = reason
            case.status = Status.APPEALED
            # 原审已表决的审批人全部回避，申诉重审至少双人复核且须由新的签名身份投票
            for a in case.approvals:
                if a.approver_id and a.approver_id not in case.recused_approvers:
                    case.recused_approvers.append(a.approver_id)
            self._event(case, case.submitted_by, "CASE_APPEALED", {"reason": reason, "appeal_count": case.appeal_count})
            case.approvals = []
            case.decision = None
            case.requires_human = True
            case.discarded_findings = []
            case.injection_flags = []
            self._save(case)
            # 申诉强制重走流程并转人工复核（除非升级 L3）；送审原件从加密存储按需恢复
            result = self.run(case, force_human=True, restore_purpose="appeal")
            self._idem_store(
                op,
                idempotency_key,
                actor,
                fingerprint,
                {"case_id": case_id, "status": result.status.value, "decision": result.decision.value if result.decision else None},
            )
            return result

    # ---------- 内部：并发锁 / 幂等 / 恢复 ----------

    @contextlib.contextmanager
    def _case_guard(self, case_id: str, purpose: str) -> Iterator[None]:
        """案件级互斥锁（跨进程，可重入仅限本线程嵌套）。"""
        held: dict[str, tuple[str, int]] = self._held_locks()
        if case_id in held:
            token, depth = held[case_id]
            held[case_id] = (token, depth + 1)
            try:
                yield
            finally:
                token2, depth2 = held[case_id]
                held[case_id] = (token2, depth2 - 1)
            return
        try:
            token = self.ledger.acquire_case_lock(case_id, owner=f"{self.actor}:{purpose}", ttl_seconds=CASE_LOCK_TTL_SECONDS)
        except ConcurrencyError as exc:
            raise GatekeeperError(f"案件 {case_id} 正在被其他操作处理，请稍后重试: {exc}") from exc
        held[case_id] = (token, 0)
        try:
            yield
        finally:
            held.pop(case_id, None)
            try:
                self.ledger.release_case_lock(case_id, token)
            except Exception:  # noqa: BLE001 - 释放失败由 TTL 兜底，不覆盖业务结果
                pass

    def _held_locks(self) -> dict[str, tuple[str, int]]:
        held = getattr(self._local, "held_locks", None)
        if held is None:
            held = {}
            self._local.held_locks = held
        return held

    def _idem_lookup(self, op: str, key: str | None, actor: str, fingerprint: str) -> dict[str, Any] | None:
        try:
            return self.ledger.idempotency_lookup(key, actor, op, fingerprint)
        except IdempotencyError as exc:
            raise GatekeeperError(str(exc)) from exc

    def _idem_store(self, op: str, key: str | None, actor: str, fingerprint: str, result: dict[str, Any]) -> None:
        try:
            self.ledger.idempotency_store(key, actor, op, fingerprint, result)
        except IdempotencyError as exc:
            raise GatekeeperError(str(exc)) from exc

    def _replay_case(self, case_id: str, op: str, key: str | None) -> AuditCase:
        case = self._load(case_id)
        self._event(case, self.actor, "IDEMPOTENT_REPLAY", {"op": op, "key_sha256": hashlib.sha256(str(key).encode("utf-8")).hexdigest()[:16]})
        self._save(case)
        return case

    @staticmethod
    def _submission_fingerprint(submission: Any) -> str:
        if isinstance(submission, Submission):
            return _fingerprint(submission_to_dict(submission))
        return _fingerprint({"type": type(submission).__name__})

    def _restore_submission(self, case: AuditCase, purpose: str) -> Submission | None:
        """按需申请短时一次性读取授权，从加密对象存储恢复送审原件。"""
        store = self.submission_store
        info = store.object_info(case.case_id)
        if info is None:
            return None
        try:
            grant = store.issue_grant(case.case_id, actor=self.actor, purpose=purpose, ttl_seconds=self.grant_ttl_seconds)
            submission = store.get(grant)
        except VaultError as exc:
            self._event(
                case,
                self.actor,
                "SUBMISSION_RESTORE_FAILED",
                {"purpose": purpose, "object_id": info["object_id"], "error": str(exc)[:200]},
            )
            return None
        self._submissions[case.case_id] = submission
        self._event(
            case,
            self.actor,
            "SUBMISSION_RESTORED",
            {
                "purpose": purpose,
                "object_id": info["object_id"],
                "plaintext_sha256": info["plaintext_sha256"],
                "grant_id": grant.grant_id,
                "ttl_seconds": grant.ttl_seconds,
                "expires_at": grant.expires_at,
            },
        )
        return submission

    def _rules_review_note(self, rule_findings: list[Any]) -> str:
        summary = self.review_book.summary()
        if summary["production_ready"]:
            return ""
        hit = self.review_book.rules_using([f.rule_id for f in rule_findings])
        return (
            f"规则库为示意实现：规则 {summary['rules_approved']}/{summary['rules_total']} 条、"
            f"条款 {summary['clauses_approved']}/{summary['clauses_total']} 条已完成法务复核"
            f"（本次命中规则中 {len(hit['pending_rules'])} 条待复核），结论仅作技术判断，不构成正式合规结论"
        )

    # ---------- 内部 ----------

    def _run_judge(self, case: AuditCase, provider: LLMProvider, rule_findings: list[Any]) -> list[Any]:
        try:
            verify_provider(provider)
        except ProviderTrustError as exc:
            case.requires_human = True
            self._event(
                case,
                "judge",
                "PROVIDER_UNTRUSTED",
                {"provider": getattr(provider, "name", "unknown"), "error": str(exc)},
            )
            return []
        try:
            request = build_request(case, self.vault)
            if request.get("truncated"):
                if request.get("sampling") == "windows" and request.get("windowed_items", 0) > 0:
                    sample_note = (
                        f"样本超出送审长度上限，已按多窗口抽样（首/中/尾，共 {request.get('total_windows', 0)} 窗）送审"
                        f"（省略 {request['omitted_chars']} 字符、{request['omitted_items']} 条），"
                        "送审前敏感字段已脱敏；规则引擎仍按原文全量检查"
                    )
                else:
                    sample_note = (
                        f"样本超出送审长度上限已截断（省略 {request['omitted_chars']} 字符、{request['omitted_items']} 条），"
                        "规则引擎仍按原文全量检查"
                    )
                if sample_note not in case.notes:
                    case.notes.append(sample_note)
                self._event(
                    case,
                    "judge",
                    "INPUT_TRUNCATED",
                    {
                        "sampling": request.get("sampling", "prefix"),
                        "truncated_items": request["truncated_items"],
                        "windowed_items": request.get("windowed_items", 0),
                        "total_windows": request.get("total_windows", 0),
                        "omitted_items": request["omitted_items"],
                        "omitted_chars": request["omitted_chars"],
                        "redacted_items": sum(1 for it in request.get("items", []) if it.get("redacted")),
                        "max_sample_chars": request["limits"]["max_sample_chars"],
                        "max_request_chars": request["limits"]["max_request_chars"],
                        "max_windows_per_sample": request["limits"].get("max_windows_per_sample"),
                    },
                )
            estimated = estimate_tokens(request)
            reservation = self.budget.reserve(estimated)
            try:
                raw = provider.judge(request)
            except BaseException:
                # 调用异常也按预估 token 记账（fail-safe，避免异常路径绕过预算）
                self.budget.settle(reservation, estimated)
                raise
            if isinstance(raw, dict) and isinstance(raw.get("tokens"), int) and not isinstance(raw.get("tokens"), bool):
                self.budget.settle(reservation, raw["tokens"])
            else:
                self.budget.settle(reservation, estimated)
            raw_findings = parse_model_output(raw)
            valid, discarded = validate_findings(case, raw_findings, self.vault, rule_findings=rule_findings)
        except LLMTimeout as exc:
            case.requires_human = True
            self._event(case, "judge", "JUDGE_TIMEOUT", {"provider": getattr(provider, "name", "unknown"), "error": str(exc)})
            return []
        except Exception as exc:  # 预算超限、解析失败、网络错误、条目校验异常等一律兜底转人工
            case.requires_human = True
            if isinstance(exc, BudgetExceeded):
                self._event(case, "judge", "JUDGE_BUDGET_EXCEEDED", {"error": str(exc), **self.budget.snapshot()})
                case.notes.append("模型调用预算/限流触发，未调用判官，转 L2 人工复核")
            else:
                self._event(case, "judge", "JUDGE_ERROR", {"error": f"{type(exc).__name__}: {exc}"})
            return []

        if any(f.needs_corroboration for f in valid):
            case.requires_human = True
            case.notes.append("存在待佐证的模型意见（与规则结果不一致或处于注入标记下），须人工独立核实")
        if discarded:
            case.requires_human = True
            case.discarded_findings.extend(discarded)
            self._event(case, "judge", "JUDGE_CITATION_INVALID", {"discarded": len(discarded), "kept": len(valid)})
        else:
            self._event(
                case,
                "judge",
                "JUDGE_COMPLETED",
                {"findings": len(valid), "model": getattr(provider, "name", "unknown")},
            )
        return valid

    def _fail(self, case: AuditCase, event_type: str, detail: str) -> AuditCase:
        """明确失败终态：不自动放行、不抛异常、保留事件与快照，并生成失败审计报告。"""
        was_failed = case.status is Status.FAILED
        case.status = Status.FAILED
        case.decision = None
        case.pending_since = None
        case.requires_human = True
        safe_detail = str(detail)[:500]
        if safe_detail not in case.notes:
            case.notes.append(f"失败终态（{event_type}）：{safe_detail}")
        self._event(case, self.actor, event_type, {"error": safe_detail})
        self._save(case)
        if not was_failed:
            # 复用 Scribe 模板输出失败报告（含“失败说明（FAILED 终态）”章节与事件时间线）
            try:
                path = self.scribe.write_failure_report(case, self.ledger.events(case.case_id))
            except Exception as exc:  # noqa: BLE001 - 报告失败不得掩盖失败终态，但需留痕
                self._event(
                    case,
                    "scribe",
                    "REPORT_WRITE_FAILED",
                    {"kind": "failure", "error": f"{type(exc).__name__}: {exc}"[:200]},
                )
                self._save(case)
            else:
                self._event(case, "scribe", "REPORT_WRITTEN", {"report": path.name, "kind": "failure"})
                self._save(case)
        return case

    def _close(self, case: AuditCase) -> None:
        case.status = Status.CLOSED
        case.pending_since = None
        self._event(
            case,
            self.actor,
            "CASE_CLOSED",
            {"decision": case.decision.value if case.decision else None, "level": case.level.value if case.level else None},
        )
        self._save(case)
        path = self.scribe.write_report(case, self.ledger.events(case.case_id))
        self._event(case, "scribe", "REPORT_WRITTEN", {"report": path.name})
        self._save(case)
        # 结案后释放内存中的送审批次明文；后续申诉/重审按需从加密存储短时恢复
        self._submissions.pop(case.case_id, None)
        self._maybe_anchor(case)

    def _maybe_anchor(self, case: AuditCase) -> None:
        if self.anchor_store is None:
            return
        try:
            record = self.anchor_store.anchor(self.ledger)
        except Exception as exc:  # noqa: BLE001 - 锚定失败须留痕告警，但不回滚已结案结果
            self.ledger.append(case.case_id, "ledger", "CHAIN_ANCHOR_FAILED", {"error": f"{type(exc).__name__}: {exc}"[:200]})
            if "链头外部锚定失败" not in " ".join(case.notes):
                case.notes.append("链头外部锚定失败，请检查外部锚定存储与签名密钥")
                self._save(case)
            return
        self.ledger.append(
            case.case_id,
            "ledger",
            "CHAIN_ANCHORED",
            {"anchor_id": record["anchor_id"], "seq": record["seq"], "head_hash": record["head_hash"], "event_count": record["event_count"]},
        )

    def release_case_memory(self, case_id: str) -> dict[str, int]:
        """显式释放案件在内存中的送审材料与隔离区原文（进程退出前可调用）。"""
        dropped = 1 if self._submissions.pop(case_id, None) is not None else 0
        purged = self.vault.purge_case(case_id)
        return {"submission_dropped": dropped, "evidence_purged": purged}

    def open_forensic(self, case_id: str, *, actor: str, role: str, reason: str, ttl_seconds: int | None = None):
        """按角色申请短时解密取证租约（一次性授权、到期自动失效、全程留痕）。

        返回的 ``ForensicLease`` 需用 ``with`` 或显式 ``close()`` 释放内存明文；
        无权限/缺理由/超期等拒绝会记 ``FORENSIC_ACCESS_DENIED`` 并抛 ``ForensicAccessError``。
        """
        if self.ledger.load_case(case_id) is None:
            raise GatekeeperError(f"案件不存在: {case_id}")
        from .forensics import ForensicChannel

        return ForensicChannel(self.submission_store, self.ledger).open(
            case_id, actor=actor, role=role, reason=reason, ttl_seconds=ttl_seconds
        )

    def _event(self, case: AuditCase, actor: str, event_type: str, payload: dict[str, Any] | None = None, ts: str | None = None) -> dict[str, Any]:
        payload = payload or {}
        ev = self.ledger.append(case.case_id, actor, event_type, payload, ts=ts)
        case.history.append({"ts": ev["ts"], "actor": actor, "event_type": event_type, "payload": payload})
        return ev

    def _save(self, case: AuditCase) -> None:
        self._cases[case.case_id] = case
        self.ledger.save_case(case)

    def _load(self, case_id: str) -> AuditCase:
        # 始终以台账为准（跨进程/并发下内存缓存可能过期）；未落库的瞬时对象才回退缓存。
        # 若缓存中已有该案件对象，则原地刷新其字段：既保证读到台账最新状态，也保持调用方
        # 持有的对象引用与主控状态同步（既有复测与演示依赖这一对象身份语义）。
        loaded = self.ledger.load_case(case_id)
        cached = self._cases.get(case_id)
        if loaded is None:
            if cached is None:
                raise GatekeeperError(f"案件不存在: {case_id}")
            return cached
        if cached is None:
            self._cases[case_id] = loaded
            return loaded
        if cached is not loaded:
            cached.__dict__.update(loaded.__dict__)
        return cached
