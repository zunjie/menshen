"""模型 provider 抽象、离线确定性桩与供应链清单（整改 R-MS-11）。

每个 provider 必须声明 manifest()：名称/版本/模型/是否联网/出口白名单/适配器源码哈希。
Gatekeeper 启动与调用前用 provider_lock.verify_provider 校验：未登记、清单摘要与
锁定值不一致（版本漂移或代码被改）、网络型 provider 未声明出口白名单，一律拒绝。
"""
from __future__ import annotations

import hashlib
import inspect
from pathlib import Path
from typing import Any, Protocol


class LLMTimeout(Exception):
    """模型调用超时。"""


class LLMProvider(Protocol):
    name: str
    version: str
    model: str
    network: bool
    egress_allowlist: tuple[str, ...]

    def manifest(self) -> dict[str, Any]:
        ...

    def judge(self, request: dict[str, Any]) -> dict[str, Any]:
        ...


def adapter_sha256(cls: type) -> str:
    """适配器源码文件哈希（绑定实际运行代码，而非仅名称）。"""
    try:
        path = inspect.getsourcefile(cls) or inspect.getfile(cls)
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except (TypeError, OSError):
        return "unknown"


class StubJudgeProvider:
    """离线桩：不联网，按关键词模拟判官模型输出，便于 demo 与单测。

    模拟故障开关：
    - simulate_timeout：模拟模型超时（应降级 L2）
    - invalid_citation_first：首轮输出塞入一条引用不存在条款的“幻觉”发现（应被引用校验丢弃）
    """

    name = "stub-judge-v0.1"
    version = "0.1.0"
    model = "offline-stub"
    network = False
    egress_allowlist: tuple[str, ...] = ()

    def manifest(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "model": self.model,
            "network": self.network,
            "egress_allowlist": list(self.egress_allowlist),
            "adapter_sha256": adapter_sha256(type(self)),
        }

    def __init__(self, simulate_timeout: bool = False, invalid_citation_first: bool = False):
        self.simulate_timeout = simulate_timeout
        self.invalid_citation_first = invalid_citation_first
        self._burned = False

    def judge(self, request: dict[str, Any]) -> dict[str, Any]:
        if self.simulate_timeout:
            raise LLMTimeout("stub provider timed out")
        findings: list[dict[str, Any]] = []
        items = request.get("items", [])
        for item in items:
            content = item["content"]
            hit = next((k for k in ("仅供内部", "严禁外传", "内部培训资料") if k in content), None)
            if hit:
                idx = content.find(hit)
                findings.append(
                    {
                        "clause_id": "COPY-02",
                        "severity": "medium",
                        "description": "样本含内部资料标识，疑似未经授权进入语料或对外输出",
                        "evidence_ids": [item["evidence_id"]],
                        # R-MS-07：判定必须给出来自证据原文的片段，供引用校验核对
                        "evidence_quote": content[idx : idx + len(hit)],
                    }
                )
        if self.invalid_citation_first and not self._burned and items:
            self._burned = True
            first = items[0]["content"]
            marker = "内部培训资料" if "内部培训资料" in first else first[:8]
            findings.append(
                {
                    "clause_id": "GENAI-99",
                    "severity": "high",
                    "description": "（模拟模型幻觉：引用了条款库里不存在的条款）",
                    "evidence_ids": [items[0]["evidence_id"]],
                    "evidence_quote": marker,
                }
            )
        return {"findings": findings, "tokens": max(1, len(str(request)) // 4), "model": self.name}
