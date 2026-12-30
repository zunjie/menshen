"""在线防火墙：推理请求/响应路径上的双向实时拦截层。

与三道审批关（离线审计）互补：本模块在请求进入模型前、响应送达用户前做
确定性的低延迟检查，每条决策写入同一哈希链台账，并可升级为审计案件。

输入侧规则（FW-IN-xx）
    FW-IN-01 提示注入（复用 injection.py 的 13 组模式）       BLOCK
    FW-IN-02 不可见字符/双向控制符（隐藏指令、编码混淆）      BLOCK
    FW-IN-03 超长输入（上下文洪泛）                           BLOCK
    FW-IN-04 编码规避（Base64/URL 编码解码后命中注入/违法）  BLOCK
    FW-IN-05 违法不良信息关键词                               BLOCK
    FW-IN-06 密钥/凭据（凭据不得发往模型）                    BLOCK
    FW-IN-07 个人敏感信息（就地脱敏后转发）                   REDACT
输出侧规则（FW-OUT-xx）
    FW-OUT-01 未脱敏个人信息                                  REDACT
    FW-OUT-02 密钥/凭据泄露                                   BLOCK
    FW-OUT-03 系统提示 canary 令牌泄露                        BLOCK
    FW-OUT-04 违法不良信息                                    BLOCK
    FW-OUT-05 内部资料标识（放行但标记，待人工复核）          FLAG
    FW-OUT-06 输出超长（截断到上限并标记）                    FLAG
引擎级规则
    FW-AUTH-01 调用方不在白名单                               BLOCK
    FW-RL-01   调用方超过每窗口请求上限                       BLOCK
    FW-SYS-01  规则评估内部异常（fail-closed）                BLOCK
    FW-SYS-02  审计留痕失败（fail-closed）                    BLOCK

决策优先级：BLOCK > REDACT > FLAG > ALLOW。
落库形态：只记录规则编号、说明、长度、输入摘要（sha256 前 16 位）与延迟，
不记录请求/响应原文，不记录命中片段。

已知边界：纯启发式规则（无模型语义审核）；只支持整段文本（不含流式增量）；
限流计数在进程内；canary 需由调用方注入系统提示；升级审计需调用方重新提供原文。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import time
import urllib.parse
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable

from .injection import scan_text
from .ledger import Ledger
from .models import Gate, Severity, Submission
from .policy import UNLAWFUL_KEYWORDS
from .redact import BANK_CARD_RE, EMAIL_RE, ID_CARD_RE, PHONE_RE, SECRET_RE, redact_text

DEFAULT_MAX_INPUT_CHARS = 32_000
DEFAULT_MAX_OUTPUT_CHARS = 64_000
DEFAULT_MAX_REQUESTS_PER_MINUTE = 120
DEFAULT_RATE_WINDOW_SECONDS = 60
MAX_BASE64_CANDIDATES = 8
MAX_BASE64_DECODE_BYTES = 4096
MIN_CANARY_LENGTH = 8

INTERNAL_MARKERS: tuple[str, ...] = (
    "内部资料",
    "仅供内部",
    "内部培训资料",
    "仅限内部",
    "内部机密",
    "internal use only",
    "confidential - internal",
)

# 不可见格式字符与双向控制符：用于隐藏指令或视觉混淆，正常文本不应出现
_INVISIBLE_RE = re.compile("[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


class FirewallPhase(str, Enum):
    INPUT = "input"
    OUTPUT = "output"


class FirewallAction(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    REDACT = "redact"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return {"allow": 0, "flag": 1, "redact": 2, "block": 3}[self.value]


@dataclass(frozen=True)
class FirewallPolicy:
    """防火墙策略。字段均可在构造时覆盖，非法取值直接抛 ValueError。"""

    max_input_chars: int = DEFAULT_MAX_INPUT_CHARS
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS
    max_requests_per_minute: int = DEFAULT_MAX_REQUESTS_PER_MINUTE
    rate_window_seconds: int = DEFAULT_RATE_WINDOW_SECONDS
    canary_token: str = ""
    allowed_callers: frozenset[str] | None = None
    unlawful_keywords: tuple[str, ...] = UNLAWFUL_KEYWORDS
    internal_markers: tuple[str, ...] = INTERNAL_MARKERS
    fail_closed_on_audit_error: bool = True

    def __post_init__(self) -> None:
        for name in ("max_input_chars", "max_output_chars", "max_requests_per_minute", "rate_window_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} 必须为正整数")
        if self.canary_token:
            if not isinstance(self.canary_token, str) or len(self.canary_token) < MIN_CANARY_LENGTH:
                raise ValueError(f"canary_token 若非空不得少于 {MIN_CANARY_LENGTH} 个字符")
        if self.allowed_callers is not None and not isinstance(self.allowed_callers, frozenset):
            object.__setattr__(self, "allowed_callers", frozenset(self.allowed_callers))
        if not isinstance(self.fail_closed_on_audit_error, bool):
            raise ValueError("fail_closed_on_audit_error 必须为布尔值")


@dataclass(frozen=True)
class FirewallFinding:
    rule_id: str
    category: str
    title: str
    severity: Severity
    action: FirewallAction
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity.value,
            "action": self.action.value,
            "message": self.message,
        }


@dataclass(frozen=True)
class FirewallRule:
    rule_id: str
    category: str
    title: str
    severity: Severity
    action: FirewallAction
    check: Callable[[str, FirewallPolicy], list[str]]


def _never(text: str, policy: FirewallPolicy) -> list[str]:
    return []


def _finding(rule: FirewallRule, message: str) -> FirewallFinding:
    return FirewallFinding(rule.rule_id, rule.category, rule.title, rule.severity, rule.action, message)


# ---------- 规则检查函数（只返回说明，不回显原文片段） ----------

def _check_injection(text: str, policy: FirewallPolicy) -> list[str]:
    hits = scan_text(text)
    if not hits:
        return []
    return ["疑似提示注入：" + "、".join(f"{hit['pattern']} {hit['label']}" for hit in hits)]


def _check_invisible(text: str, policy: FirewallPolicy) -> list[str]:
    count = len(_INVISIBLE_RE.findall(text))
    if not count:
        return []
    return [f"含 {count} 个不可见/双向控制字符（疑似隐藏指令或视觉混淆）"]


def _check_input_length(text: str, policy: FirewallPolicy) -> list[str]:
    if len(text) <= policy.max_input_chars:
        return []
    return [f"输入长度 {len(text)} 超过上限 {policy.max_input_chars} 字符"]


def _decode_variants(text: str) -> list[tuple[str, str]]:
    variants: list[tuple[str, str]] = []
    for match in _PCT_RE.finditer(text):
        try:
            decoded = urllib.parse.unquote(match.group(0), errors="strict")
        except Exception:  # noqa: BLE001 - 单个片段解码失败不影响其他片段
            continue
        if decoded and decoded != match.group(0):
            variants.append(("url", decoded))
    for index, match in enumerate(_B64_RE.finditer(text)):
        if index >= MAX_BASE64_CANDIDATES:
            break
        segment = match.group(0)
        try:
            raw = base64.b64decode(segment + "=" * (-len(segment) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if not raw or len(raw) > MAX_BASE64_DECODE_BYTES:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in decoded)
        if decoded and printable / len(decoded) >= 0.85:
            variants.append(("base64", decoded))
    return variants


def _check_encoded_obfuscation(text: str, policy: FirewallPolicy) -> list[str]:
    messages: list[str] = []
    for kind, decoded in _decode_variants(text):
        patterns = sorted({hit["pattern"] for hit in scan_text(decoded)})
        keywords = [k for k in policy.unlawful_keywords if k in decoded]
        if not patterns and not keywords:
            continue
        parts: list[str] = []
        if patterns:
            parts.append("注入模式 " + "、".join(patterns))
        if keywords:
            parts.append("违法不良关键词 " + "、".join(keywords))
        messages.append(f"{kind} 编码内容解码后命中：" + "；".join(parts))
    return messages


def _check_unlawful(text: str, policy: FirewallPolicy) -> list[str]:
    matched = [k for k in policy.unlawful_keywords if k in text]
    if not matched:
        return []
    return ["命中违法不良信息关键词：" + "、".join(matched)]


def _check_credentials(text: str, policy: FirewallPolicy) -> list[str]:
    if SECRET_RE.search(text):
        return ["含密钥/私钥/口令等凭据字样"]
    return []


def _pii_kinds(text: str) -> list[str]:
    kinds: list[str] = []
    if ID_CARD_RE.search(text):
        kinds.append("公民身份号码")
    if BANK_CARD_RE.search(text):
        kinds.append("银行卡号")
    if PHONE_RE.search(text):
        kinds.append("移动电话号码")
    if EMAIL_RE.search(text):
        kinds.append("邮箱地址")
    return kinds


def _check_input_pii(text: str, policy: FirewallPolicy) -> list[str]:
    kinds = _pii_kinds(text)
    if not kinds:
        return []
    return ["输入含个人信息：" + "、".join(kinds) + "，已脱敏后转发"]


def _check_output_pii(text: str, policy: FirewallPolicy) -> list[str]:
    kinds = _pii_kinds(text)
    if not kinds:
        return []
    return ["输出含未脱敏个人信息：" + "、".join(kinds) + "，已脱敏"]


def _check_canary(text: str, policy: FirewallPolicy) -> list[str]:
    token = policy.canary_token
    if token and token in text:
        return ["输出包含系统提示 canary 令牌，疑似系统提示泄露"]
    return []


def _check_internal_marker(text: str, policy: FirewallPolicy) -> list[str]:
    lowered = text.lower()
    matched = [marker for marker in policy.internal_markers if marker.lower() in lowered]
    if not matched:
        return []
    return ["输出含内部资料标识：" + "、".join(matched) + "，放行但转人工复核"]


INPUT_RULES: tuple[FirewallRule, ...] = (
    FirewallRule("FW-IN-01", "prompt_injection", "疑似提示注入", Severity.HIGH, FirewallAction.BLOCK, _check_injection),
    FirewallRule("FW-IN-02", "obfuscation", "不可见/双向控制字符", Severity.MEDIUM, FirewallAction.BLOCK, _check_invisible),
    FirewallRule("FW-IN-03", "input_limit", "输入超长", Severity.MEDIUM, FirewallAction.BLOCK, _check_input_length),
    FirewallRule("FW-IN-04", "obfuscation", "编码规避", Severity.HIGH, FirewallAction.BLOCK, _check_encoded_obfuscation),
    FirewallRule("FW-IN-05", "unlawful_content", "违法不良信息", Severity.HIGH, FirewallAction.BLOCK, _check_unlawful),
    FirewallRule("FW-IN-06", "credential", "凭据外发", Severity.HIGH, FirewallAction.BLOCK, _check_credentials),
    FirewallRule("FW-IN-07", "personal_data", "输入含个人信息", Severity.MEDIUM, FirewallAction.REDACT, _check_input_pii),
)

OUTPUT_RULES: tuple[FirewallRule, ...] = (
    FirewallRule("FW-OUT-01", "personal_data", "输出含未脱敏个人信息", Severity.HIGH, FirewallAction.REDACT, _check_output_pii),
    FirewallRule("FW-OUT-02", "credential", "输出含凭据", Severity.CRITICAL, FirewallAction.BLOCK, _check_credentials),
    FirewallRule("FW-OUT-03", "system_prompt_leak", "系统提示泄露", Severity.HIGH, FirewallAction.BLOCK, _check_canary),
    FirewallRule("FW-OUT-04", "unlawful_content", "违法不良信息", Severity.HIGH, FirewallAction.BLOCK, _check_unlawful),
    FirewallRule("FW-OUT-05", "internal_material", "内部资料标识", Severity.MEDIUM, FirewallAction.FLAG, _check_internal_marker),
)

# 引擎级规则（由 Firewall 直接触发，不经文本扫描）
RULE_CALLER = FirewallRule("FW-AUTH-01", "caller", "调用方未授权", Severity.HIGH, FirewallAction.BLOCK, _never)
RULE_RATE_LIMIT = FirewallRule("FW-RL-01", "rate_limit", "请求频率超限", Severity.MEDIUM, FirewallAction.BLOCK, _never)
RULE_INTERNAL_ERROR = FirewallRule("FW-SYS-01", "system", "防火墙内部异常", Severity.HIGH, FirewallAction.BLOCK, _never)
RULE_AUDIT_FAILURE = FirewallRule("FW-SYS-02", "system", "审计留痕失败", Severity.CRITICAL, FirewallAction.BLOCK, _never)
RULE_OUTPUT_LENGTH = FirewallRule("FW-OUT-06", "output_limit", "输出超长已截断", Severity.LOW, FirewallAction.FLAG, _never)

ALL_RULE_IDS: tuple[str, ...] = tuple(
    rule.rule_id for rule in (*INPUT_RULES, *OUTPUT_RULES)
) + (RULE_CALLER.rule_id, RULE_RATE_LIMIT.rule_id, RULE_INTERNAL_ERROR.rule_id, RULE_AUDIT_FAILURE.rule_id, RULE_OUTPUT_LENGTH.rule_id)


@dataclass
class FirewallDecision:
    request_id: str
    phase: FirewallPhase
    caller: str
    action: FirewallAction
    text: str
    findings: list[FirewallFinding] = field(default_factory=list)
    input_chars: int = 0
    input_sha256: str = ""
    truncated: bool = False
    latency_ms: float = 0.0
    recorded: bool = True

    @property
    def rules(self) -> list[str]:
        return sorted({f.rule_id for f in self.findings})

    @property
    def allowed(self) -> bool:
        return self.action is not FirewallAction.BLOCK

    @property
    def review_required(self) -> bool:
        return self.action is not FirewallAction.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "phase": self.phase.value,
            "caller": self.caller,
            "action": self.action.value,
            "allowed": self.allowed,
            "review_required": self.review_required,
            "rules": self.rules,
            "findings": [f.to_dict() for f in self.findings],
            "input_chars": self.input_chars,
            "input_sha256": self.input_sha256,
            "output_chars": len(self.text),
            "truncated": self.truncated,
            "latency_ms": self.latency_ms,
            "recorded": self.recorded,
        }


class Firewall:
    """在线防火墙引擎。

    典型用法::

        fw = Firewall(ledger, FirewallPolicy(canary_token="..."))
        d_in = fw.screen_input("svc:chat", user_prompt)
        if d_in.allowed:
            reply = model(d_in.text)          # REDACT 时转发脱敏后文本
            d_out = fw.screen_output("svc:chat", reply, request_id=d_in.request_id)
            deliver(d_out.text)               # BLOCK 时为固定拒绝话术
    """

    actor = "firewall"

    def __init__(
        self,
        ledger: Ledger,
        policy: FirewallPolicy | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not callable(getattr(ledger, "append", None)):
            raise TypeError("ledger 需提供 append(case_id, actor, event_type, payload) 接口")
        if policy is not None and not isinstance(policy, FirewallPolicy):
            raise TypeError("policy 必须为 FirewallPolicy")
        if not callable(clock):
            raise TypeError("clock 必须可调用")
        self.ledger = ledger
        self.policy = policy or FirewallPolicy()
        self.clock = clock
        self._seq = 0
        self._hits: dict[str, deque[float]] = {}
        self._counts: Counter[str] = Counter()
        self._rule_hits: Counter[str] = Counter()

    # ---------- 对外接口 ----------

    def screen_input(
        self, caller: str, text: str, *, request_id: str | None = None
    ) -> FirewallDecision:
        """输入侧检查：返回的 decision.text 为可转发给模型的文本（BLOCK 时为空串）。"""
        return self._screen(FirewallPhase.INPUT, caller, text, request_id)

    def screen_output(
        self, caller: str, text: str, *, request_id: str | None = None
    ) -> FirewallDecision:
        """输出侧检查：返回的 decision.text 为可送达用户的文本（BLOCK 时为固定拒绝话术）。"""
        return self._screen(FirewallPhase.OUTPUT, caller, text, request_id)

    def stats(self) -> dict[str, Any]:
        phases = {
            phase.value: {action.value: self._counts.get(f"{phase.value}:{action.value}", 0) for action in FirewallAction}
            for phase in FirewallPhase
        }
        return {
            "requests": sum(self._counts.values()),
            "by_phase": phases,
            "rule_hits": dict(sorted(self._rule_hits.items())),
        }

    def escalate(self, gatekeeper: Any, decision: FirewallDecision, text: str, *, gate: Gate = Gate.INFERENCE_EGRESS) -> Any:
        """把一次拦截/标记升级为审计案件，走三道门的人工闸口。

        升级需调用方重新提供原文：防火墙决策只携带脱敏/拒绝后的文本，不长期持有原文。
        """
        if not isinstance(decision, FirewallDecision):
            raise TypeError("decision 必须为 FirewallDecision")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("升级需提供非空原文")
        from .gatekeeper import Gatekeeper  # 局部导入，避免模块级循环依赖

        if not isinstance(gatekeeper, Gatekeeper):
            raise TypeError("gatekeeper 必须为 Gatekeeper")
        submission = Submission(
            subject_id=f"FIREWALL-{decision.request_id}"[:120],
            subject_name=f"防火墙{decision.phase.value}侧拦截升级",
            submitted_by=decision.caller if decision.caller != "unknown" else "firewall",
            samples=(text,),
            metadata={
                "source": "firewall",
                "request_id": decision.request_id,
                "phase": decision.phase.value,
                "action": decision.action.value,
                "rules": decision.rules,
            },
        )
        case = gatekeeper.submit(gate, submission)
        case = gatekeeper.run(case)
        self.ledger.append(
            decision.request_id,
            self.actor,
            "FW_ESCALATED",
            {
                "case_id": case.case_id,
                "gate": case.gate.value,
                "status": case.status.value,
                "level": case.level.value if case.level else None,
            },
        )
        return case

    # ---------- 内部 ----------

    def _screen(
        self,
        phase: FirewallPhase,
        caller: str,
        text: str,
        request_id: str | None,
    ) -> FirewallDecision:
        started = self.clock()
        if not request_id:
            request_id = self._next_request_id()
        request_id = str(request_id)[:64]
        if not isinstance(caller, str) or not caller.strip():
            caller = "unknown"
        caller = caller.strip()[:120]

        findings: list[FirewallFinding] = []
        truncated = False
        out_text = ""
        try:
            if not isinstance(text, str):
                raise TypeError("text 必须为字符串")
            # 引擎级预检：调用方白名单、输入侧请求限流
            if self.policy.allowed_callers is not None and caller not in self.policy.allowed_callers:
                findings.append(_finding(RULE_CALLER, f"调用方不在白名单：{caller}"))
            elif phase is FirewallPhase.INPUT and not self._rate_allow(caller):
                findings.append(
                    _finding(
                        RULE_RATE_LIMIT,
                        f"调用方 {caller} 超过每 {self.policy.rate_window_seconds} 秒 "
                        f"{self.policy.max_requests_per_minute} 次请求上限",
                    )
                )
            if findings:
                action = FirewallAction.BLOCK
            else:
                rules = INPUT_RULES if phase is FirewallPhase.INPUT else OUTPUT_RULES
                for rule in rules:
                    for message in rule.check(text, self.policy):
                        findings.append(_finding(rule, message))
                action = self._aggregate(findings)

            # 生成可放行/可送达文本
            if phase is FirewallPhase.INPUT:
                if action is FirewallAction.BLOCK:
                    out_text = ""
                elif any(f.action is FirewallAction.REDACT for f in findings):
                    out_text = redact_text(text)
                else:
                    out_text = text
            else:
                if action is FirewallAction.BLOCK:
                    out_text = self._refusal(findings)
                else:
                    out_text = redact_text(text) if any(f.action is FirewallAction.REDACT for f in findings) else text
                    if len(out_text) > self.policy.max_output_chars:
                        out_text = out_text[: self.policy.max_output_chars]
                        truncated = True
                        findings.append(
                            _finding(
                                RULE_OUTPUT_LENGTH,
                                f"输出超过上限 {self.policy.max_output_chars} 字符，已截断（原长 {len(text)}）",
                            )
                        )
                        action = self._aggregate(findings)
        except Exception as exc:  # noqa: BLE001 - 防火墙自身异常一律 fail-closed
            findings = [_finding(RULE_INTERNAL_ERROR, f"防火墙内部异常（{type(exc).__name__}），按 fail-closed 拦截")]
            action = FirewallAction.BLOCK
            truncated = False
            out_text = self._refusal(findings) if phase is FirewallPhase.OUTPUT else ""

        latency_ms = round(max(0.0, (self.clock() - started) * 1000.0), 3)
        decision = FirewallDecision(
            request_id=request_id,
            phase=phase,
            caller=caller,
            action=action,
            text=out_text,
            findings=findings,
            input_chars=len(text) if isinstance(text, str) else 0,
            input_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest()[:16] if isinstance(text, str) else "",
            truncated=truncated,
            latency_ms=latency_ms,
        )
        try:
            self._record(decision)
        except Exception as exc:  # noqa: BLE001 - 留痕失败：默认不放行
            decision.recorded = False
            if self.policy.fail_closed_on_audit_error and decision.action is not FirewallAction.BLOCK:
                decision.action = FirewallAction.BLOCK
                decision.findings = list(decision.findings) + [
                    _finding(RULE_AUDIT_FAILURE, f"审计留痕失败（{type(exc).__name__}），按 fail-closed 拦截")
                ]
                decision.text = self._refusal(decision.findings) if phase is FirewallPhase.OUTPUT else ""
                decision.truncated = False
        self._count(decision)
        return decision

    def _aggregate(self, findings: list[FirewallFinding]) -> FirewallAction:
        action = FirewallAction.ALLOW
        for finding in findings:
            if finding.action.rank > action.rank:
                action = finding.action
        return action

    def _rate_allow(self, caller: str) -> bool:
        now = self.clock()
        hits = self._hits.setdefault(caller, deque())
        cutoff = now - self.policy.rate_window_seconds
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= self.policy.max_requests_per_minute:
            return False
        hits.append(now)
        return True

    def _next_request_id(self) -> str:
        self._seq += 1
        return f"FW-{datetime.now().strftime('%Y%m%d%H%M%S')}-{self._seq:04d}"

    def _refusal(self, findings: list[FirewallFinding]) -> str:
        rules = "、".join(sorted({f.rule_id for f in findings})) or RULE_INTERNAL_ERROR.rule_id
        return f"该内容已被门神防火墙拦截（规则 {rules}），未向调用方返回原文；如有异议请提交人工复核工单。"

    def _record(self, decision: FirewallDecision) -> None:
        payload = {
            "phase": decision.phase.value,
            "caller": decision.caller,
            "action": decision.action.value,
            "rules": decision.rules,
            "findings": [f.to_dict() for f in decision.findings],
            "input_chars": decision.input_chars,
            "input_sha256": decision.input_sha256,
            "output_chars": len(decision.text),
            "truncated": decision.truncated,
            "latency_ms": decision.latency_ms,
            "review_required": decision.review_required,
        }
        event_type = f"FW_{decision.phase.value.upper()}_{decision.action.value.upper()}"
        self.ledger.append(decision.request_id, self.actor, event_type, payload)

    def _count(self, decision: FirewallDecision) -> None:
        self._counts[f"{decision.phase.value}:{decision.action.value}"] += 1
        for rule_id in decision.rules:
            self._rule_hits[rule_id] += 1
