"""门神 · 模型与数据合规审计智能体（骨架）。

快速试跑：
    python -m menshen.demo
"""
from .approval import ApprovalAuthority, ApprovalError, ApproverIdentity
from .budget import BudgetExceeded, CallBudget
from .firewall import (
    Firewall,
    FirewallAction,
    FirewallDecision,
    FirewallFinding,
    FirewallPhase,
    FirewallPolicy,
)
from .gatekeeper import Gatekeeper, GatekeeperError
from .inputs import SubmissionError, validate_submission
from .ledger import IntegrityError, Ledger
from .models import (
    AuditCase,
    Decision,
    Disposition,
    Finding,
    Gate,
    Level,
    Severity,
    Status,
    Submission,
)
from .provider_lock import ProviderTrustError, verify_provider
from .providers import LLMProvider, LLMTimeout, StubJudgeProvider
from .vault import EvidenceVault

__all__ = [
    "AuditDomain",
    "AuditFinding",
    "AuditInputError",
    "AuditReport",
    "AuditVerdict",
    "CodeAuditPolicy",
    "CodeAuditor",
    "DataAuditPolicy",
    "DataAuditor",
    "ApprovalAuthority",
    "ApprovalError",
    "ApproverIdentity",
    "AuditCase",
    "BudgetExceeded",
    "CallBudget",
    "Decision",
    "Disposition",
    "EvidenceVault",
    "Finding",
    "Firewall",
    "FirewallAction",
    "FirewallDecision",
    "FirewallFinding",
    "FirewallPhase",
    "FirewallPolicy",
    "Gate",
    "Gatekeeper",
    "GatekeeperError",
    "Gateway",
    "GatewayConfig",
    "HttpUpstreamBackend",
    "IntegrityError",
    "Ledger",
    "Level",
    "LLMProvider",
    "LLMTimeout",
    "LogAuditPolicy",
    "LogAuditor",
    "NetworkAuditor",
    "OfflineEchoBackend",
    "ProviderTrustError",
    "Severity",
    "Status",
    "Submission",
    "SubmissionError",
    "StubJudgeProvider",
    "UpstreamError",
    "UpstreamProtocolError",
    "UpstreamTimeout",
    "validate_submission",
    "verify_provider",
]

_LAZY_EXPORTS = {
    "Gateway": ("gateway", "Gateway"),
    "GatewayConfig": ("gateway", "GatewayConfig"),
    "HttpUpstreamBackend": ("gateway", "HttpUpstreamBackend"),
    "OfflineEchoBackend": ("gateway", "OfflineEchoBackend"),
    "UpstreamError": ("gateway", "UpstreamError"),
    "UpstreamProtocolError": ("gateway", "UpstreamProtocolError"),
    "UpstreamTimeout": ("gateway", "UpstreamTimeout"),
    "AuditDomain": ("audit", "AuditDomain"),
    "AuditFinding": ("audit", "AuditFinding"),
    "AuditInputError": ("audit", "AuditInputError"),
    "AuditReport": ("audit", "AuditReport"),
    "AuditVerdict": ("audit", "AuditVerdict"),
    "NetworkAuditor": ("netaudit", "NetworkAuditor"),
    "DataAuditPolicy": ("dataaudit", "DataAuditPolicy"),
    "DataAuditor": ("dataaudit", "DataAuditor"),
    "CodeAuditPolicy": ("codeaudit", "CodeAuditPolicy"),
    "CodeAuditor": ("codeaudit", "CodeAuditor"),
    "LogAuditPolicy": ("logaudit", "LogAuditPolicy"),
    "LogAuditor": ("logaudit", "LogAuditor"),
}


def __getattr__(name: str):
    # 延迟导入网关与审计模块，避免 `python -m menshen.gateway` / `python -m menshen.netaudit`
    # 等 CLI 触发 runpy 重复导入告警
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        import importlib

        module_name, attr = target
        module = importlib.import_module(f".{module_name}", __name__)
        return getattr(module, attr)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
