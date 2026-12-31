"""在线防火墙共享状态存储：限流窗口、输入/输出配对与决策计数。

默认使用进程内 `MemoryFirewallStore`；多实例/重启后需要共享限流与统计时，
使用 `SqliteFirewallStore`（同机或共享文件系统），实现同一个 `FirewallStore`
协议即可替换为 Redis/集中式网关存储。

配对语义：输入侧请求获准后登记 `(caller, request_id)`；同一 `request_id` 的
输出侧检查在限流窗口内不再额外消耗配额（正常一轮对话只占 1 个名额），但未配对
的输出请求必须自己消耗配额——输出侧不再绕过限流。
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any, Callable, Protocol

WINDOW_ACTIONS = ("allow", "flag", "redact", "block")
WINDOW_PHASES = ("input", "output")
DEFAULT_STORE_TIMEOUT = 30.0
DEFAULT_STORE_RETRIES = 40


class FirewallStoreError(RuntimeError):
    """防火墙共享状态存储不可用/操作失败（防火墙按 fail-closed 处理）。"""


class FirewallStore(Protocol):
    def rate_check(
        self,
        caller: str,
        now: float,
        window_seconds: int,
        limit: int,
        *,
        request_id: str = "",
        phase: str = "input",
    ) -> str: ...

    def record(self, phase: str, action: str, rules: list[str] | tuple[str, ...]) -> None: ...

    def snapshot(self) -> dict[str, Any]: ...

    def close(self) -> None: ...


def _empty_phase_counts() -> dict[str, dict[str, int]]:
    return {phase: {action: 0 for action in WINDOW_ACTIONS} for phase in WINDOW_PHASES}


class MemoryFirewallStore:
    """进程内存储（默认）：单实例/演示/测试用，重启即丢失。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._hits: dict[str, deque[float]] = {}
        self._admitted: dict[tuple[str, str], float] = {}
        self._counts: Counter[tuple[str, str]] = Counter()
        self._rule_hits: Counter[str] = Counter()

    def rate_check(
        self,
        caller: str,
        now: float,
        window_seconds: int,
        limit: int,
        *,
        request_id: str = "",
        phase: str = "input",
    ) -> str:
        with self._lock:
            cutoff = now - window_seconds
            hits = self._hits.setdefault(caller, deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if request_id:
                stale = [key for key, ts in self._admitted.items() if ts <= cutoff]
                for key in stale:
                    del self._admitted[key]
                if phase == "output":
                    admitted_ts = self._admitted.get((caller, request_id))
                    if admitted_ts is not None and admitted_ts > cutoff:
                        return "paired"
            if len(hits) >= limit:
                return "limited"
            hits.append(now)
            if request_id:
                self._admitted[(caller, request_id)] = now
            return "allowed"

    def record(self, phase: str, action: str, rules: list[str] | tuple[str, ...]) -> None:
        with self._lock:
            self._counts[(phase, action)] += 1
            for rule_id in rules:
                self._rule_hits[rule_id] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            by_phase = _empty_phase_counts()
            for (phase, action), count in self._counts.items():
                by_phase.setdefault(phase, {}).setdefault(action, 0)
                by_phase[phase][action] = count
            return {
                "requests": sum(self._counts.values()),
                "by_phase": by_phase,
                "rule_hits": dict(sorted(self._rule_hits.items())),
                "backend": "memory",
                "shared": False,
            }

    def close(self) -> None:
        return None


class SqliteFirewallStore:
    """SQLite 共享存储：限流窗口、输入/输出配对与计数跨实例/重启共享。"""

    def __init__(
        self,
        path: str | Path,
        *,
        namespace: str = "default",
        timeout: float = DEFAULT_STORE_TIMEOUT,
        max_retries: int = DEFAULT_STORE_RETRIES,
    ) -> None:
        if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 120:
            raise FirewallStoreError("namespace 须为 1~120 字符的非空字符串")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise FirewallStoreError("timeout 必须为正数")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries <= 0:
            raise FirewallStoreError("max_retries 必须为正整数")
        self.path = Path(path)
        self.namespace = namespace.strip()
        self.timeout = float(timeout)
        self.max_retries = max_retries
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise FirewallStoreError(f"无法创建防火墙共享存储目录: {type(exc).__name__}") from exc
        self._init_schema()

    # ---------- 连接与事务 ----------

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(str(self.path), timeout=self.timeout, isolation_level=None, check_same_thread=False)
            conn.execute(f"PRAGMA busy_timeout={int(self.timeout * 1000)}")
            return conn
        except sqlite3.Error as exc:
            raise FirewallStoreError(f"无法打开防火墙共享存储: {type(exc).__name__}") from exc

    def _run(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        last: Exception | None = None
        for attempt in range(self.max_retries):
            conn = self._connect()
            try:
                return fn(conn)
            except sqlite3.OperationalError as exc:
                message = str(exc).lower()
                if "locked" in message or "busy" in message:
                    last = exc
                    time.sleep(min(0.005 * (2 ** min(attempt, 8)), 0.5))
                    continue
                raise FirewallStoreError(f"防火墙共享存储操作失败: {type(exc).__name__}") from exc
            except FirewallStoreError:
                raise
            except sqlite3.Error as exc:
                raise FirewallStoreError(f"防火墙共享存储操作失败: {type(exc).__name__}") from exc
            finally:
                conn.close()
        raise FirewallStoreError("防火墙共享存储繁忙，重试耗尽") from last

    def _init_schema(self) -> None:
        def init(conn: sqlite3.Connection) -> None:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS fw_rate (
                    namespace TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fw_rate ON fw_rate(namespace, caller, ts);
                CREATE TABLE IF NOT EXISTS fw_admitted (
                    namespace TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    PRIMARY KEY (namespace, caller, request_id)
                );
                CREATE INDEX IF NOT EXISTS idx_fw_admitted_ts ON fw_admitted(namespace, ts);
                CREATE TABLE IF NOT EXISTS fw_counters (
                    namespace TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    action TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY (namespace, phase, action)
                );
                CREATE TABLE IF NOT EXISTS fw_rule_hits (
                    namespace TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    PRIMARY KEY (namespace, rule_id)
                );
                """
            )

        self._run(init)

    # ---------- 协议实现 ----------

    def rate_check(
        self,
        caller: str,
        now: float,
        window_seconds: int,
        limit: int,
        *,
        request_id: str = "",
        phase: str = "input",
    ) -> str:
        def check(conn: sqlite3.Connection) -> str:
            cutoff = now - window_seconds
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "DELETE FROM fw_rate WHERE namespace=? AND caller=? AND ts<=?",
                    (self.namespace, caller, cutoff),
                )
                conn.execute("DELETE FROM fw_admitted WHERE namespace=? AND ts<=?", (self.namespace, cutoff))
                if request_id and phase == "output":
                    row = conn.execute(
                        "SELECT ts FROM fw_admitted WHERE namespace=? AND caller=? AND request_id=?",
                        (self.namespace, caller, request_id),
                    ).fetchone()
                    if row is not None and row[0] > cutoff:
                        conn.execute("COMMIT")
                        return "paired"
                row = conn.execute(
                    "SELECT COUNT(*) FROM fw_rate WHERE namespace=? AND caller=?",
                    (self.namespace, caller),
                ).fetchone()
                if int(row[0]) >= limit:
                    conn.execute("COMMIT")
                    return "limited"
                conn.execute(
                    "INSERT INTO fw_rate (namespace, caller, ts) VALUES (?,?,?)",
                    (self.namespace, caller, now),
                )
                if request_id:
                    conn.execute(
                        "INSERT INTO fw_admitted (namespace, caller, request_id, ts) VALUES (?,?,?,?) "
                        "ON CONFLICT(namespace, caller, request_id) DO UPDATE SET ts=excluded.ts",
                        (self.namespace, caller, request_id, now),
                    )
                conn.execute("COMMIT")
                return "allowed"
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

        return self._run(check)

    def record(self, phase: str, action: str, rules: list[str] | tuple[str, ...]) -> None:
        def write(conn: sqlite3.Connection) -> None:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO fw_counters (namespace, phase, action, count) VALUES (?,?,?,1) "
                    "ON CONFLICT(namespace, phase, action) DO UPDATE SET count=count+1",
                    (self.namespace, phase, action),
                )
                for rule_id in rules:
                    conn.execute(
                        "INSERT INTO fw_rule_hits (namespace, rule_id, count) VALUES (?,?,1) "
                        "ON CONFLICT(namespace, rule_id) DO UPDATE SET count=count+1",
                        (self.namespace, rule_id),
                    )
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

        self._run(write)

    def snapshot(self) -> dict[str, Any]:
        def read(conn: sqlite3.Connection) -> dict[str, Any]:
            by_phase = _empty_phase_counts()
            total = 0
            rows = conn.execute(
                "SELECT phase, action, count FROM fw_counters WHERE namespace=?", (self.namespace,)
            ).fetchall()
            for phase, action, count in rows:
                by_phase.setdefault(str(phase), {})[str(action)] = int(count)
                total += int(count)
            rule_rows = conn.execute(
                "SELECT rule_id, count FROM fw_rule_hits WHERE namespace=? ORDER BY rule_id", (self.namespace,)
            ).fetchall()
            return {
                "requests": total,
                "by_phase": by_phase,
                "rule_hits": {str(rule_id): int(count) for rule_id, count in rule_rows},
                "backend": "sqlite",
                "shared": True,
                "backend_path": str(self.path),
                "namespace": self.namespace,
            }

        return self._run(read)

    def close(self) -> None:
        """保留接口：索引连接按操作短时打开并立即关闭，无长期连接。"""
        return None
