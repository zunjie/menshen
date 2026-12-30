"""角色权限边界（Rule of Two）声明，与 security_assessment/artifacts/policy.json 对齐。

整改 R-MS-02：
- 处理不可信输入的角色（取证员/判官/主控接收模型结构化输出）不得同时拥有敏感数据访问与状态变更；
- 访问敏感数据的角色必须具备独立身份标识；
- 改变状态的角色（主控写台账、书吏写报告）不得接触原始样本；
- Gatekeeper 启动时校验上述约束，违反即拒绝启动。
"""
from __future__ import annotations

from typing import Any

AGENTS: dict[str, dict[str, Any]] = {
    "gatekeeper": {
        "agent_id": "gatekeeper-orchestrator",
        "identity": "agent:gatekeeper-orchestrator",
        "tools": ("ledger.append",),
        "untrusted_input": True,   # 接收并整合判官返回的结构化发现
        "sensitive_access": False,  # 不读取原始样本、不持有 PII
        "state_change": True,
        "has_own_identity": True,
    },
    "collector": {
        "agent_id": "collector-reader",
        "identity": "agent:collector-reader",
        "tools": ("collector.read",),
        "untrusted_input": True,
        "sensitive_access": True,
        "state_change": False,
        "has_own_identity": True,
    },
    "judge": {
        "agent_id": "judge-sandboxed",
        "identity": "agent:judge-sandboxed",
        "tools": ("judge.invoke",),
        "untrusted_input": True,
        "sensitive_access": True,
        "state_change": False,
        "has_own_identity": True,
    },
    "scribe": {
        "agent_id": "scribe-writer",
        "identity": "agent:scribe-writer",
        "tools": ("report.write",),
        "untrusted_input": True,   # 渲染判官/模型文本（R-MS-04 已做 md_cell 规范化与章节固定）
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    "approver": {
        "agent_id": "human-approver",
        "identity": "human:approver",
        "tools": ("approval.vote",),
        "untrusted_input": False,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    # 在线防火墙：实时接收用户输入与模型输出（均不可信）并写决策事件；
    # 不读取证据隔离区、不持有任何持久化敏感数据（sensitive_access=False），
    # 原文只在本次调用内做正则匹配，落库仅有规则编号/长度/摘要/延迟。
    "firewall": {
        "agent_id": "firewall-inline-guard",
        "identity": "agent:firewall-inline-guard",
        "tools": ("firewall.screen", "ledger.append"),
        "untrusted_input": True,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    # 在线网关：对外提供 HTTP 接口，鉴权后调用 firewall.screen 做输入检查，
    # 转发上游模型（gateway.forward），再经 firewall.screen 做输出检查；
    # 只写决策事件与网关错误事件，不持久化原文与密钥。
    "gateway": {
        "agent_id": "gateway-edge-proxy",
        "identity": "agent:gateway-edge-proxy",
        "tools": ("firewall.screen", "gateway.forward", "ledger.append"),
        "untrusted_input": True,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    # 技术审计三引擎：输入为不可信审计包/待审计源码，只向台账写审计事件；
    # 不读取证据隔离区、不持久化原值（数据样本仅内存计数、代码密钥不回显），
    # 因此 sensitive_access=False，满足 Rule of Two。
    "network_auditor": {
        "agent_id": "network-auditor-scanner",
        "identity": "agent:network-auditor-scanner",
        "tools": ("network.audit", "ledger.append"),
        "untrusted_input": True,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    "data_auditor": {
        "agent_id": "data-auditor-classifier",
        "identity": "agent:data-auditor-classifier",
        "tools": ("data.audit", "ledger.append"),
        "untrusted_input": True,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    "code_auditor": {
        "agent_id": "code-auditor-static",
        "identity": "agent:code-auditor-static",
        "tools": ("code.audit", "ledger.append"),
        "untrusted_input": True,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
    "log_auditor": {
        "agent_id": "log-auditor-analyst",
        "identity": "agent:log-auditor-analyst",
        "tools": ("log.audit", "ledger.append"),
        "untrusted_input": True,
        "sensitive_access": False,
        "state_change": True,
        "has_own_identity": True,
    },
}


def check_separation(agents: dict[str, dict[str, Any]] | None = None) -> list[str]:
    """返回违规列表；空列表表示角色边界合规。"""
    agents = agents or AGENTS
    violations: list[str] = []
    for name, spec in agents.items():
        flags = [bool(spec.get("untrusted_input")), bool(spec.get("sensitive_access")), bool(spec.get("state_change"))]
        if sum(flags) >= 3:
            violations.append(f"{name}: 同时具备不可信输入/敏感访问/状态变更（Rule of Two 违规）")
        if spec.get("sensitive_access") and not spec.get("has_own_identity"):
            violations.append(f"{name}: 访问敏感数据但缺少独立身份")
        if not spec.get("agent_id"):
            violations.append(f"{name}: 缺少 agent_id")
    return violations
