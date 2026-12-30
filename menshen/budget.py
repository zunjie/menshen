"""模型调用预算与限流（整改 R-MS-08）。

- 每日 token 预算与每日调用次数上限：超限抛 BudgetExceeded，由主控转为人工复核（不自动放行）；
- 每分钟调用次数限流（滑动窗口）：防止瞬时滥用；
- clock 可注入，便于离线回归测试。

注：预算计数当前为进程内状态；多实例/重启后的全局预算需在生产环境接入共享计数（见 README 已知边界）。
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque

DEFAULT_DAILY_TOKENS = 200_000
DEFAULT_DAILY_CALLS = 1_000
DEFAULT_MAX_CALLS_PER_MINUTE = 60


class BudgetExceeded(RuntimeError):
    """超过调用预算或限流阈值。"""


@dataclass
class CallBudget:
    daily_tokens: int = DEFAULT_DAILY_TOKENS
    daily_calls: int = DEFAULT_DAILY_CALLS
    max_calls_per_minute: int = DEFAULT_MAX_CALLS_PER_MINUTE
    clock: Callable[[], float] = field(default_factory=lambda: time.monotonic, repr=False)
    tokens_used: int = field(default=0, init=False)
    calls: int = field(default=0, init=False)
    _window: Deque[float] = field(default_factory=deque, init=False, repr=False)

    def _prune(self, now: float) -> None:
        while self._window and now - self._window[0] > 60.0:
            self._window.popleft()

    def check(self, estimated_tokens: int) -> None:
        """调用前预检：预算不足、次数用尽或触发限流即抛 BudgetExceeded。"""
        if estimated_tokens < 0:
            raise ValueError("estimated_tokens 不能为负")
        now = self.clock()
        self._prune(now)
        if self.calls >= self.daily_calls:
            raise BudgetExceeded(f"每日调用次数预算已用尽（上限 {self.daily_calls}）")
        if self.tokens_used + estimated_tokens > self.daily_tokens:
            raise BudgetExceeded(
                f"每日 token 预算不足（已用 {self.tokens_used}，预估 {estimated_tokens}，上限 {self.daily_tokens}）"
            )
        if len(self._window) >= self.max_calls_per_minute:
            raise BudgetExceeded(f"每分钟调用次数超过限流阈值（上限 {self.max_calls_per_minute}）")

    def record(self, tokens: int) -> None:
        """调用后记账。"""
        now = self.clock()
        self._prune(now)
        self.calls += 1
        self.tokens_used += max(0, int(tokens))
        self._window.append(now)

    def snapshot(self) -> dict[str, Any]:
        return {
            "tokens_used": self.tokens_used,
            "daily_tokens": self.daily_tokens,
            "calls": self.calls,
            "daily_calls": self.daily_calls,
            "calls_last_minute": len(self._window),
            "max_calls_per_minute": self.max_calls_per_minute,
        }
