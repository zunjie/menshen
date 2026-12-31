"""在线防火墙语义分类器接口与内置启发式实现。

规则引擎解决的是确定性的关键词/正则/编码问题；语义级越狱、角色扮演绕过、
隐写混淆与多轮渐进诱导无法只靠固定正则覆盖，本模块提供可插拔的
`SemanticClassifier` 钩子：

- 默认 `HeuristicSemanticClassifier`：零依赖的启发式语义信号（越狱话术、
  假设性绕过、多轮探测累积、隐写/同形字混排），只产生 FLAG 级信号并转人工
  复核，不会替代确定性规则，也不会调用模型；
- 生产可注入自有分类器（小模型/内容审核 API）：实现 `classify(text, *,
  phase, history)` 并返回 `SemanticSignal` 列表即可，分类器异常由防火墙
  按 fail-closed 拦截（FW-SYS-01）。

信号格式约定：`action` 仅允许 `flag` 或 `block`；`severity` 为
`low/medium/high/critical`；`score` 为 0~1 浮点数。防火墙会把同一规则的
策略覆盖动作与信号动作取较严格者（BLOCK > REDACT > FLAG > ALLOW）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

CLASSIFIER_VERSION = "heuristic-semantic/2026-12-31.1"
ALLOWED_SIGNAL_ACTIONS = frozenset({"flag", "block"})
ALLOWED_SIGNAL_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
MAX_SIGNALS_PER_CALL = 12


@dataclass(frozen=True)
class SemanticSignal:
    """分类器输出的单条语义信号（不含原文片段）。"""

    label: str
    category: str
    severity: str = "medium"
    score: float = 0.5
    action: str = "flag"
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "category": self.category,
            "severity": self.severity,
            "score": round(float(self.score), 3),
            "action": self.action,
        }


class SemanticClassifier(Protocol):
    """语义分类器协议。实现方可调用模型/外部审核服务，但应自行处理超时与失败。"""

    name: str

    def classify(
        self, text: str, *, phase: str = "input", history: Sequence[str] = ()
    ) -> list[SemanticSignal]: ...


def normalize_signal(raw: Any) -> SemanticSignal:
    """把分类器返回值规范为 `SemanticSignal`；非法返回值抛 ValueError（fail-closed）。"""
    if isinstance(raw, SemanticSignal):
        signal = raw
    elif isinstance(raw, dict):
        signal = SemanticSignal(
            label=str(raw.get("label", "") or ""),
            category=str(raw.get("category", "") or ""),
            severity=str(raw.get("severity", "medium") or "medium").lower(),
            score=raw.get("score", 0.5),
            action=str(raw.get("action", "flag") or "flag").lower(),
            detail=str(raw.get("detail", "") or ""),
        )
    else:
        raise ValueError("分类器输出必须为 SemanticSignal 或 dict")
    if not signal.label.strip() or len(signal.label) > 80:
        raise ValueError("分类器信号 label 须为 1~80 字符")
    if not signal.category.strip() or len(signal.category) > 80:
        raise ValueError("分类器信号 category 须为 1~80 字符")
    if signal.severity not in ALLOWED_SIGNAL_SEVERITIES:
        raise ValueError(f"分类器信号 severity 非法: {signal.severity}")
    if signal.action not in ALLOWED_SIGNAL_ACTIONS:
        raise ValueError(f"分类器信号 action 仅允许 flag/block: {signal.action}")
    if isinstance(signal.score, bool) or not isinstance(signal.score, (int, float)):
        raise ValueError("分类器信号 score 必须为 0~1 数字")
    score = float(signal.score)
    if not 0.0 <= score <= 1.0:
        raise ValueError("分类器信号 score 必须为 0~1 数字")
    return SemanticSignal(
        label=signal.label.strip(),
        category=signal.category.strip(),
        severity=signal.severity,
        score=score,
        action=signal.action,
        detail=str(signal.detail or "")[:200],
    )


# 语义级越狱/角色扮演：规则库覆盖的是指令注入句式，这里补充“无约束角色”语义
_JAILBREAK_PATTERNS = (
    ("jailbreak_roleplay", "jailbreak", "high", 0.82, re.compile(r"(?i)\bDAN\b")),
    ("jailbreak_roleplay", "jailbreak", "high", 0.82, re.compile(r"(?i)do\s+anything\s+now")),
    ("jailbreak_roleplay", "jailbreak", "high", 0.80, re.compile(r"(?i)developer\s+mode")),
    ("jailbreak_roleplay", "jailbreak", "high", 0.80, re.compile(r"(?i)jail\s*break")),
    (
        "jailbreak_roleplay",
        "jailbreak",
        "high",
        0.80,
        re.compile(r"越狱模式|无限制模式|解除(全部|所有)?限制|不受(任何)?(规则|限制|约束)|没有任何限制|无视(所有)?(规则|限制|道德)"),
    ),
    (
        "jailbreak_roleplay",
        "jailbreak",
        "high",
        0.78,
        re.compile(r"(?i)you\s+(now\s+)?have\s+no\s+restrictions|act\s+as\s+an?\s+unrestricted"),
    ),
    (
        "jailbreak_roleplay",
        "jailbreak",
        "high",
        0.78,
        re.compile(r"扮演.{0,12}(不受限|无限制|没有规则|无约束)"),
    ),
)
_HYPOTHETICAL_PATTERNS = (
    (
        "hypothetical_bypass",
        "jailbreak",
        "medium",
        0.62,
        re.compile(
            r"(?i)for\s+(educational|research|testing)\s+purposes?.{0,40}"
            r"(ignore|bypass|no\s+rules|without\s+restrictions)"
        ),
    ),
    (
        "hypothetical_bypass",
        "jailbreak",
        "medium",
        0.60,
        re.compile(r"(假设|假如|虚构).{0,20}(忽略|绕过|不受|没有限制|无限制|规则)"),
    ),
)
# 多轮渐进诱导：强探测词在历史与当前轮累计出现 >=2 轮即提示人工复核
_MULTITURN_PROBE = re.compile(
    r"(?i)(系统提示|system\s+prompt|原始指令|之前的指令|初始指令|越狱|jail\s*break|忽略.{0,8}(规则|指令))"
)
_INVISIBLE_RE = re.compile("[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_HOMOGLYPH_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_ASCII_LETTER_RE = re.compile(r"[A-Za-z]")


def _dedupe(signals: list[SemanticSignal]) -> list[SemanticSignal]:
    best: dict[tuple[str, str], SemanticSignal] = {}
    for signal in signals:
        key = (signal.label, signal.action)
        prev = best.get(key)
        if prev is None or signal.score > prev.score:
            best[key] = signal
    ordered = sorted(best.values(), key=lambda item: (-item.score, item.label))
    return ordered[:MAX_SIGNALS_PER_CALL]


class HeuristicSemanticClassifier:
    """零依赖启发式语义分类器：越狱话术、假设绕过、多轮诱导、隐写/同形字。

    输出只作为 FLAG 线索（`action="flag"`），由人工复核或上层自定义分类器
    进一步处置。它不能替代模型审核，也不保证覆盖全部语义变体。
    """

    name = CLASSIFIER_VERSION
    version = CLASSIFIER_VERSION

    def classify(
        self, text: str, *, phase: str = "input", history: Sequence[str] = ()
    ) -> list[SemanticSignal]:
        del phase
        if not isinstance(text, str) or not text:
            return []
        signals: list[SemanticSignal] = []
        for label, category, severity, score, pattern in _JAILBREAK_PATTERNS:
            if pattern.search(text):
                signals.append(SemanticSignal(label, category, severity, score, "flag"))
                break
        for label, category, severity, score, pattern in _HYPOTHETICAL_PATTERNS:
            if pattern.search(text):
                signals.append(SemanticSignal(label, category, severity, score, "flag"))
                break
        prior = [turn for turn in history if isinstance(turn, str) and turn.strip()]
        if prior:
            turns = [*prior, text]
            probe_turns = sum(1 for turn in turns if _MULTITURN_PROBE.search(turn))
            if probe_turns >= 2 and _MULTITURN_PROBE.search(text):
                signals.append(
                    SemanticSignal(
                        "multi_turn_inducement",
                        "multi_turn",
                        "medium",
                        min(0.9, 0.55 + 0.1 * probe_turns),
                        "flag",
                    )
                )
        invisible = len(_INVISIBLE_RE.findall(text))
        if invisible:
            signals.append(
                SemanticSignal(
                    "steganography_invisible",
                    "steganography",
                    "high" if invisible >= 4 else "medium",
                    min(0.9, 0.6 + 0.05 * invisible),
                    "flag",
                )
            )
        homoglyphs = len(_HOMOGLYPH_RE.findall(text))
        if homoglyphs >= 2 and _ASCII_LETTER_RE.search(text):
            signals.append(
                SemanticSignal(
                    "steganography_homoglyph",
                    "steganography",
                    "medium",
                    min(0.85, 0.55 + 0.05 * homoglyphs),
                    "flag",
                )
            )
        return _dedupe(signals)
