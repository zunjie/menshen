"""模型调用预算与限流（整改 R-MS-08）。

- 每日 token 预算与每日调用次数上限：超限抛 BudgetExceeded，由主控转为人工复核（不自动放行）；
- 每分钟调用次数限流（滑动窗口）：防止瞬时滥用；
- 支持两种计数后端：
  - 默认进程内计数（``CallBudget()``，兼容既有测试/单实例部署）；
  - 共享存储（``CallBudget(store=SqliteBudgetStore(path))``）：跨实例、重启后共享，
    以 SQLite 事务（``BEGIN IMMEDIATE``）原子完成“校验 + 预留”，多进程并发不会超卖；
- 主控调用采用原子 ``reserve()`` / ``settle()``：调用前预留（占用 1 次调用与预估 token），
  调用后按实际 token 结算；调用异常按预估计入（fail-safe 不放水）；
- 共享后端按墙钟（``wall_clock``）划分自然日与分钟窗口，跨主机部署时时间基准一致；
  可替换为 Redis/数据库等实现相同方法的存储适配器。

注：SQLite 共享存储适用于同机/共享文件系统多进程；跨机多实例生产环境请替换为集中式存储。
"""
from __future__ import annotations

import json
import sqlite3
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Protocol

DEFAULT_DAILY_TOKENS = 200_000
DEFAULT_DAILY_CALLS = 1_000
DEFAULT_MAX_CALLS_PER_MINUTE = 60
WINDOW_SECONDS = 60.0


class BudgetExceeded(RuntimeError):
    """超过调用预算或限流阈值。"""


@dataclass(frozen=True)
class Reservation:
    """一次调用预留的凭据（用于调用后按实际 token 结算）。"""

    day: str
    estimated_tokens: int
    call_index: int = 0
    backend: str = "memory"


class BudgetStore(Protocol):
    """共享预算存储协议（可替换为 Redis / 数据库等集中式实现）。"""

    def check(self, day: str, now: float, estimated_tokens: int, *, daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> None:
        ...

    def reserve(self, day: str, now: float, estimated_tokens: int, *, daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> int:
        ...

    def settle(self, day: str, estimated_tokens: int, actual_tokens: int) -> None:
        ...

    def record(self, day: str, now: float, tokens: int) -> None:
        ...

    def snapshot(self, day: str, now: float, *, daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> dict[str, Any]:
        ...


def _prune_window(window: list[float], now: float) -> list[float]:
    return [ts for ts in window if now - ts <= WINDOW_SECONDS]


def _validate_estimated(estimated_tokens: int) -> int:
    if not isinstance(estimated_tokens, int) or isinstance(estimated_tokens, bool) or estimated_tokens < 0:
        raise ValueError("estimated_tokens 必须为非负整数")
    return estimated_tokens


def _validate_limits(estimated_tokens: int, tokens_used: int, calls: int, window: list[float], daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> None:
    if calls >= daily_calls:
        raise BudgetExceeded(f"每日调用次数预算已用尽（上限 {daily_calls}）")
    if tokens_used + estimated_tokens > daily_tokens:
        raise BudgetExceeded(
            f"每日 token 预算不足（已用 {tokens_used}，预估 {estimated_tokens}，上限 {daily_tokens}）"
        )
    if len(window) >= max_calls_per_minute:
        raise BudgetExceeded(f"每分钟调用次数超过限流阈值（上限 {max_calls_per_minute}）")


class SqliteBudgetStore:
    """基于 SQLite 的共享预算存储：按自然日分桶，事务内原子校验+预留。"""

    def __init__(self, path: str | Path, *, namespace: str = "default", timeout: float = 30.0, max_retries: int = 40):
        self.path = Path(path)
        self.namespace = str(namespace or "default")
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        if self.path.parent and not self.path.parent.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=self.timeout, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000")
        except sqlite3.Error:
            pass
        return conn

    def _init_schema(self) -> None:
        def op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS budget_usage (
                    namespace TEXT NOT NULL,
                    day TEXT NOT NULL,
                    tokens INTEGER NOT NULL,
                    calls INTEGER NOT NULL,
                    window TEXT NOT NULL,
                    PRIMARY KEY (namespace, day)
                )
                """
            )

        self._tx(op, write=True)

    def _tx(self, fn: Callable[[sqlite3.Connection], Any], *, write: bool) -> Any:
        last: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                conn = self._connect()
            except sqlite3.Error as exc:
                raise BudgetExceeded(f"共享预算存储不可用: {exc}") from exc
            try:
                if write:
                    conn.execute("BEGIN IMMEDIATE")
                try:
                    result = fn(conn)
                except BaseException:
                    if write:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                    raise
                if write:
                    conn.execute("COMMIT")
                return result
            except sqlite3.OperationalError as exc:
                last = exc
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    time.sleep(min(0.5, 0.005 * (2 ** min(attempt, 6))))
                    continue
                raise BudgetExceeded(f"共享预算存储不可用: {exc}") from exc
            except sqlite3.Error as exc:
                raise BudgetExceeded(f"共享预算存储不可用: {exc}") from exc
            finally:
                conn.close()
        raise BudgetExceeded(f"共享预算存储繁忙（已重试 {self.max_retries} 次）: {last}") from last

    def _load(self, conn: sqlite3.Connection, day: str) -> tuple[int, int, list[float]]:
        row = conn.execute(
            "SELECT tokens, calls, window FROM budget_usage WHERE namespace=? AND day=?",
            (self.namespace, day),
        ).fetchone()
        if row is None:
            return 0, 0, []
        try:
            window = [float(x) for x in json.loads(row["window"] or "[]")]
        except (TypeError, ValueError, json.JSONDecodeError):
            window = []
        return int(row["tokens"]), int(row["calls"]), window

    def _save(self, conn: sqlite3.Connection, day: str, tokens: int, calls: int, window: list[float]) -> None:
        conn.execute(
            "INSERT INTO budget_usage (namespace, day, tokens, calls, window) VALUES (?,?,?,?,?) "
            "ON CONFLICT(namespace, day) DO UPDATE SET tokens=excluded.tokens, calls=excluded.calls, window=excluded.window",
            (self.namespace, day, int(max(0, tokens)), int(max(0, calls)), json.dumps(window)),
        )

    def check(self, day: str, now: float, estimated_tokens: int, *, daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> None:
        estimated = _validate_estimated(estimated_tokens)

        def op(conn: sqlite3.Connection) -> None:
            tokens, calls, window = self._load(conn, day)
            window = _prune_window(window, now)
            _validate_limits(estimated, tokens, calls, window, daily_tokens, daily_calls, max_calls_per_minute)

        self._tx(op, write=False)

    def reserve(self, day: str, now: float, estimated_tokens: int, *, daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> int:
        estimated = _validate_estimated(estimated_tokens)

        def op(conn: sqlite3.Connection) -> int:
            tokens, calls, window = self._load(conn, day)
            window = _prune_window(window, now)
            _validate_limits(estimated, tokens, calls, window, daily_tokens, daily_calls, max_calls_per_minute)
            self._save(conn, day, tokens + estimated, calls + 1, window + [now])
            return calls + 1

        return int(self._tx(op, write=True))

    def settle(self, day: str, estimated_tokens: int, actual_tokens: int) -> None:
        delta = max(0, int(actual_tokens)) - int(estimated_tokens)

        def op(conn: sqlite3.Connection) -> None:
            tokens, calls, window = self._load(conn, day)
            self._save(conn, day, max(0, tokens + delta), calls, window)

        self._tx(op, write=True)

    def record(self, day: str, now: float, tokens: int) -> None:
        def op(conn: sqlite3.Connection) -> None:
            cur_tokens, calls, window = self._load(conn, day)
            window = _prune_window(window, now)
            self._save(conn, day, cur_tokens + max(0, int(tokens)), calls + 1, window + [now])

        self._tx(op, write=True)

    def snapshot(self, day: str, now: float, *, daily_tokens: int, daily_calls: int, max_calls_per_minute: int) -> dict[str, Any]:
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            tokens, calls, window = self._load(conn, day)
            window = _prune_window(window, now)
            return {
                "tokens_used": tokens,
                "daily_tokens": daily_tokens,
                "calls": calls,
                "daily_calls": daily_calls,
                "calls_last_minute": len(window),
                "max_calls_per_minute": max_calls_per_minute,
                "backend": "sqlite",
                "backend_path": str(self.path),
                "namespace": self.namespace,
                "day": day,
            }

        return self._tx(op, write=False)


@dataclass
class CallBudget:
    daily_tokens: int = DEFAULT_DAILY_TOKENS
    daily_calls: int = DEFAULT_DAILY_CALLS
    max_calls_per_minute: int = DEFAULT_MAX_CALLS_PER_MINUTE
    clock: Callable[[], float] = field(default_factory=lambda: time.monotonic, repr=False)
    store: BudgetStore | None = None
    wall_clock: Callable[[], float] = field(default_factory=lambda: time.time, repr=False)
    _tokens_used: int = field(default=0, init=False, repr=False)
    _calls: int = field(default=0, init=False, repr=False)
    _window: Deque[float] = field(default_factory=deque, init=False, repr=False)

    # ---------- 共享后端辅助 ----------

    @property
    def shared(self) -> bool:
        return self.store is not None

    def _day(self, wall_now: float) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(wall_now))

    @property
    def tokens_used(self) -> int:
        if self.store is None:
            return self._tokens_used
        now = self.wall_clock()
        snap = self.store.snapshot(
            self._day(now),
            now,
            daily_tokens=self.daily_tokens,
            daily_calls=self.daily_calls,
            max_calls_per_minute=self.max_calls_per_minute,
        )
        return int(snap["tokens_used"])

    @property
    def calls(self) -> int:
        if self.store is None:
            return self._calls
        now = self.wall_clock()
        snap = self.store.snapshot(
            self._day(now),
            now,
            daily_tokens=self.daily_tokens,
            daily_calls=self.daily_calls,
            max_calls_per_minute=self.max_calls_per_minute,
        )
        return int(snap["calls"])

    # ---------- 进程内计数（兼容接口） ----------

    def _prune(self, now: float) -> None:
        while self._window and now - self._window[0] > WINDOW_SECONDS:
            self._window.popleft()

    # ---------- 公共接口 ----------

    def check(self, estimated_tokens: int) -> None:
        """调用前预检：预算不足、次数用尽或触发限流即抛 BudgetExceeded（不改变计数）。"""
        estimated = _validate_estimated(estimated_tokens)
        if self.store is not None:
            now = self.wall_clock()
            self.store.check(
                self._day(now),
                now,
                estimated,
                daily_tokens=self.daily_tokens,
                daily_calls=self.daily_calls,
                max_calls_per_minute=self.max_calls_per_minute,
            )
            return
        now = self.clock()
        self._prune(now)
        _validate_limits(estimated, self._tokens_used, self._calls, list(self._window), self.daily_tokens, self.daily_calls, self.max_calls_per_minute)

    def reserve(self, estimated_tokens: int) -> Reservation:
        """原子预留：校验并占用 1 次调用 + 预估 token（多实例下由共享事务保证不超卖）。"""
        estimated = _validate_estimated(estimated_tokens)
        if self.store is not None:
            now = self.wall_clock()
            day = self._day(now)
            call_index = self.store.reserve(
                day,
                now,
                estimated,
                daily_tokens=self.daily_tokens,
                daily_calls=self.daily_calls,
                max_calls_per_minute=self.max_calls_per_minute,
            )
            return Reservation(day=day, estimated_tokens=estimated, call_index=int(call_index), backend="sqlite")
        self.check(estimated)
        now = self.clock()
        self._calls += 1
        self._tokens_used += estimated
        self._window.append(now)
        return Reservation(day=self._day(self.wall_clock()), estimated_tokens=estimated, call_index=self._calls, backend="memory")

    def settle(self, reservation: Reservation | None, actual_tokens: int) -> None:
        """调用后按实际 token 结算（预留时已计入预估 token）。"""
        actual = max(0, int(actual_tokens))
        if reservation is None:
            # 兼容未预留直接结算：按一次新调用记账
            self.record(actual)
            return
        estimated = int(reservation.estimated_tokens)
        if self.store is not None:
            self.store.settle(reservation.day, estimated, actual)
            return
        self._tokens_used = max(0, self._tokens_used + (actual - estimated))

    def record(self, tokens: int) -> None:
        """调用后记账（未使用 reserve 时的兼容接口）。"""
        if self.store is not None:
            now = self.wall_clock()
            self.store.record(self._day(now), now, int(tokens))
            return
        now = self.clock()
        self._prune(now)
        self._calls += 1
        self._tokens_used += max(0, int(tokens))
        self._window.append(now)

    def snapshot(self) -> dict[str, Any]:
        if self.store is not None:
            now = self.wall_clock()
            return self.store.snapshot(
                self._day(now),
                now,
                daily_tokens=self.daily_tokens,
                daily_calls=self.daily_calls,
                max_calls_per_minute=self.max_calls_per_minute,
            )
        return {
            "tokens_used": self._tokens_used,
            "daily_tokens": self.daily_tokens,
            "calls": self._calls,
            "daily_calls": self.daily_calls,
            "calls_last_minute": len(self._window),
            "max_calls_per_minute": self.max_calls_per_minute,
            "backend": "memory",
        }
