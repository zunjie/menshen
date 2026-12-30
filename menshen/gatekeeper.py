"""门神主控：接件 → 校验 → 取证 → 检测 → 定级 → 分流到三级闸口 → 留痕。

整改：
- R-MS-05：入口 schema 校验失败进入 FAILED 终态（VALIDATION_ERROR），run() 顶层兜底
  任何未预期异常也落 FAILED + CASE_FAILED，不向调用方抛出、不留在中间状态。
- R-MS-08：判官调用前做预算/限流预检（BudgetExceeded → 转人工），请求超长截断并留痕。
- R-MS-09：样本注入检测命中即标记并强制 L2 人工复核，规则事实层独立保留。
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from . import agents, approval, injection, policy
from .approval import ApprovalAuthority, ApproverIdentity
from .budget import BudgetExceeded, CallBudget
from .inputs import validate_submission
from .ledger import Ledger, now_iso
from .models import AuditCase, Decision, Disposition, Gate, Level, Status, Submission
from .provider_lock import ProviderTrustError, verify_provider
from .providers import LLMProvider, LLMTimeout
from .roles import Collector, Scribe, build_request, estimate_tokens, parse_model_output, validate_findings
from .vault import EvidenceVault

GATE_PREFIX = {
    Gate.CORPUS_INTAKE: "COR",
    Gate.MODEL_RELEASE: "MOD",
    Gate.INFERENCE_EGRESS: "EGR",
}


class GatekeeperError(RuntimeError):
    pass


class Gatekeeper:
    actor = "gatekeeper"

    def __init__(
        self,
        ledger: Ledger,
        provider: LLMProvider,
        out_dir: str | Path,
        authority: ApprovalAuthority | None = None,
        budget: CallBudget | None = None,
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
        self.scribe = Scribe(out_dir)
        # 原始样本只存于内存隔离区，不随审计单/快照/台账流转
        self.vault = EvidenceVault()
        # 审批身份签发/验签方；生产环境替换为 SSO/工单系统验签公钥
        self.authority = authority or ApprovalAuthority()
        # R-MS-08：调用预算与限流（默认每日 20 万 token）
        self.budget = budget or CallBudget()
        self._submissions: dict[str, Submission] = {}
        self._cases: dict[str, AuditCase] = {}

    # ---------- 入口 ----------

    def submit(self, gate: Gate, submission: Submission) -> AuditCase:
        gate_ok = isinstance(gate, Gate)
        prefix = GATE_PREFIX.get(gate, "ERR") if gate_ok else "ERR"
        existing = sum(1 for c in self.ledger.all_cases() if c.case_id.startswith(f"MS-{prefix}-"))
        case = AuditCase(
            case_id=f"MS-{prefix}-{existing + 1:04d}",
            gate=gate if gate_ok else Gate.CORPUS_INTAKE,
            subject_id=getattr(submission, "subject_id", ""),
            subject_name=getattr(submission, "subject_name", ""),
            submitted_by=getattr(submission, "submitted_by", ""),
            created_at=now_iso(),
        )
        self._submissions[case.case_id] = submission
        self._cases[case.case_id] = case
        self._event(case, self.actor, "CASE_RECEIVED", {"gate": case.gate.value, "subject": str(case.subject_id)[:80]})
        problems = validate_submission(gate, submission)
        if problems:
            self._fail(case, "VALIDATION_ERROR", "；".join(problems))
            return case
        self._save(case)
        return case

    def run(self, case: AuditCase, provider: LLMProvider | None = None, force_human: bool = False) -> AuditCase:
        if case.status is Status.FAILED:
            return case
        submission = self._submissions.get(case.case_id)
        try:
            if submission is None:
                return self._fail(case, "SUBMISSION_UNAVAILABLE", "送审原件不在内存，无法重新取证，转失败终态")
            problems = validate_submission(case.gate, submission)
            if problems:
                return self._fail(case, "VALIDATION_ERROR", "；".join(problems))
            return self._run(case, provider or self.provider, force_human, submission)
        except Exception as exc:  # noqa: BLE001 - 顶层兜底：任何异常都落明确失败终态，不向调用方抛
            return self._fail(case, "CASE_FAILED", f"{type(exc).__name__}: {exc}")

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
            case.notes.append("输入疑似提示注入，判官意见按低可信处理，强制转 L2 人工复核（规则事实独立保留）")
            self._event(
                case,
                "guard",
                "INJECTION_DETECTED",
                {
                    "count": len(flags),
                    "patterns": sorted({f["pattern"] for f in flags}),
                    "evidence_ids": sorted({f["evidence_id"] for f in flags}),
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
        self._event(case, self.actor, "CASE_GRADED", {"level": level.value, "reasons": "；".join(reasons)})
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

    def approve(self, case_id: str, identity: ApproverIdentity, comment: str = "") -> AuditCase:
        """登记通过票。identity 须为 ApprovalAuthority 签发且绑定本案的身份断言。"""
        return self._vote(case_id, identity, True, comment)

    def reject(self, case_id: str, identity: ApproverIdentity, comment: str = "") -> AuditCase:
        return self._vote(case_id, identity, False, comment)

    def approval_view(self, case_id: str) -> str:
        """审批人视图文本：模型意见默认折叠，证据摘要与规则事实现行展示。"""
        return self.scribe.render_approval_view(self._load(case_id))

    def _vote(self, case_id: str, identity: ApproverIdentity, approve: bool, comment: str) -> AuditCase:
        case = self._load(case_id)
        if case.level is None:
            raise GatekeeperError(f"案件 {case_id} 尚未定级")
        try:
            done = approval.apply_vote(case, self.authority, identity, approve, comment, now_iso())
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
        return case

    def tick_timeouts(self, now: datetime | None = None) -> list[AuditCase]:
        """L2 复核超时按默认保守策略驳回；L3 永不自动超时，只能人工推进。"""
        now = now or datetime.now()
        expired: list[AuditCase] = []
        for snapshot in self.ledger.all_cases():
            if snapshot.status is not Status.PENDING_APPROVAL or snapshot.level is not Level.L2:
                continue
            case = self._load(snapshot.case_id)
            dl = approval.deadline(case)
            if dl is not None and dl < now:
                case.decision = Decision.TIMEOUT_BLOCK
                case.notes.append("L2 复核超时，按默认保守策略驳回（不放行）")
                ts = now.isoformat(timespec="seconds")
                self._event(case, self.actor, "APPROVAL_TIMEOUT_DEFAULT_BLOCK", {"deadline": dl.isoformat(timespec="seconds")}, ts=ts)
                self._close(case)
                expired.append(case)
        return expired

    # ---------- 申诉 ----------

    def appeal(self, case_id: str, reason: str) -> AuditCase:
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
        # 申诉强制重走流程并转人工复核（除非升级 L3）
        return self.run(case, force_human=True)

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
                case.notes.append(
                    f"样本超出送审长度上限已截断（省略 {request['omitted_chars']} 字符、{request['omitted_items']} 条），规则引擎仍按原文全量检查"
                )
                self._event(
                    case,
                    "judge",
                    "INPUT_TRUNCATED",
                    {
                        "truncated_items": request["truncated_items"],
                        "omitted_items": request["omitted_items"],
                        "omitted_chars": request["omitted_chars"],
                        "max_sample_chars": request["limits"]["max_sample_chars"],
                        "max_request_chars": request["limits"]["max_request_chars"],
                    },
                )
            estimated = estimate_tokens(request)
            self.budget.check(estimated)
            raw = provider.judge(request)
            if isinstance(raw, dict) and isinstance(raw.get("tokens"), int) and not isinstance(raw.get("tokens"), bool):
                self.budget.record(raw["tokens"])
            else:
                self.budget.record(estimated)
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
        """明确失败终态：不自动放行、不抛异常、保留事件与快照。"""
        case.status = Status.FAILED
        case.decision = None
        case.pending_since = None
        case.requires_human = True
        safe_detail = str(detail)[:500]
        if safe_detail not in case.notes:
            case.notes.append(f"失败终态（{event_type}）：{safe_detail}")
        self._event(case, self.actor, event_type, {"error": safe_detail})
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

    def _event(self, case: AuditCase, actor: str, event_type: str, payload: dict[str, Any] | None = None, ts: str | None = None) -> dict[str, Any]:
        payload = payload or {}
        ev = self.ledger.append(case.case_id, actor, event_type, payload, ts=ts)
        case.history.append({"ts": ev["ts"], "actor": actor, "event_type": event_type, "payload": payload})
        return ev

    def _save(self, case: AuditCase) -> None:
        self._cases[case.case_id] = case
        self.ledger.save_case(case)

    def _load(self, case_id: str) -> AuditCase:
        case = self._cases.get(case_id) or self.ledger.load_case(case_id)
        if case is None:
            raise GatekeeperError(f"案件不存在: {case_id}")
        self._cases[case_id] = case
        return case
