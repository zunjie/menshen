"""追加式审计台账：事件哈希链 + 案件快照锚定（SQLite）。只增不改。

整改 R-MS-03：案件快照不再游离于哈希链之外。
- 每次 save_case 先算快照摘要（sha256(canonical data)），写入 cases 后在同一事务内
  追加 CASE_SNAPSHOT 事件（含 data_sha256 与 status/level/decision 摘要）；
- verify_case_snapshot() 用最新 CASE_SNAPSHOT 锚点比对快照内容与三列摘要；
- load_case()/all_cases() 默认校验，失败抛 IntegrityError（告警并拒绝返回被篡改快照）；
- verify_all() 一次校验事件链 + 全部快照，并可叠加外部锚点校验（见 anchor.py）。

遗留边界收敛（并发、写权限、幂等、历史库）：
- 写权限：连接级 SQLite authorizer 只允许 save_case 在受控窗口内写 cases 表，
  禁止对 events 做 UPDATE/DELETE，禁止 DROP/ALTER/ATTACH；其他代码路径直写 cases 即报错；
- 并发：连接加线程锁；写操作走 BEGIN IMMEDIATE 事务；case_locks 表提供跨进程案件级锁
  （带 TTL，过期可被接管），approve/appeal 等变更必须持锁；
- 幂等：idempotency 表以幂等键（存 sha256 摘要，不存原值）记录操作指纹与结果，
  重放返回同一结果，键相同但主体/操作/请求不同则拒绝（IdempotencyError）；
- 历史库：无 meta.schema_version 或案件缺 CASE_SNAPSHOT 锚点的库标记为 legacy，
  verify_all() 分别给出 tampered_cases 与 unanchored_cases，并需显式迁移
  （backfill_anchors 回填锚点或 rebuild_legacy_ledger 重建）。
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from .models import AuditCase, case_from_dict, case_to_dict
from .redact import sanitize

SCHEMA_VERSION = 2
DUMP_SCHEMA = "menshen.ledger_dump/v1"
MAX_IDEMPOTENCY_KEY_CHARS = 200


class IntegrityError(RuntimeError):
    """台账或案件快照完整性校验失败（疑似篡改）。"""


class ConcurrencyError(RuntimeError):
    """案件正被其他操作持有并发锁（或锁状态异常）。"""


class IdempotencyError(RuntimeError):
    """幂等键被用于不同的操作/主体/请求内容。"""


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


_DENIED_ACTIONS = tuple(
    getattr(sqlite3, name)
    for name in ("SQLITE_DROP_TABLE", "SQLITE_DROP_INDEX", "SQLITE_ALTER_TABLE", "SQLITE_DROP_TRIGGER", "SQLITE_DROP_VIEW", "SQLITE_ATTACH", "SQLITE_DETACH")
    if hasattr(sqlite3, name)
)
_WRITE_ACTIONS = tuple(getattr(sqlite3, name) for name in ("SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE"))


def _locked(method):
    """串行化同一连接上的读操作：避免读到另一线程未提交事务的中间状态。"""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class Ledger:
    def __init__(self, db_path: str | Path, anchor_store: Any = None):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._local = threading.local()
        # 允许网关等上层服务从工作线程使用同一连接；并发由 self._lock 与数据库事务串行化
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._anchor_store = anchor_store
        self._init_schema()
        self.conn.set_authorizer(self._authorizer)

    # ---------- 初始化 / 权限 ----------

    def _init_schema(self) -> None:
        with self._lock:
            existed = (
                self.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone() is not None
            )
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    level TEXT,
                    decision TEXT,
                    data TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency (
                    key_hash TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    op TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    result TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS case_locks (
                    case_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    token TEXT NOT NULL,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS counters (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                );
                """
            )
            if not existed:
                # 新库：写入 schema 版本、账本标识与创建时间；旧库（已有 events 表但无 meta）保持 legacy 待迁移
                self.conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('created_at', ?)", (now_iso(),))
                self.conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('ledger_id', ?)", ("ldg-" + secrets.token_hex(8),))
                self.conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))

    def _authorizer(self, action: int, arg1: Any, arg2: Any, dbname: Any, source: Any) -> int:
        if action in _WRITE_ACTIONS:
            table = str(arg1 or "").lower()
            if table == "cases":
                allowed = bool(getattr(self._local, "allow_cases_write", False))
                return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY
            if table == "events" and action != sqlite3.SQLITE_INSERT:
                return sqlite3.SQLITE_DENY
        if action in _DENIED_ACTIONS:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def close(self) -> None:
        """关闭数据库连接（测试与优雅退出用；关闭后不可再读写）。"""
        with self._lock:
            self.conn.close()

    @contextlib.contextmanager
    def _tx(self) -> Iterator[None]:
        """写事务：线程内可重入，跨线程/跨进程用 BEGIN IMMEDIATE 串行化。"""
        with self._lock:
            if self._tx_depth > 0:
                self._tx_depth += 1
                try:
                    yield
                finally:
                    self._tx_depth -= 1
                return
            self._tx_depth = 1
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.conn.execute("COMMIT")
            except BaseException:
                try:
                    self.conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                self._tx_depth = 0

    @_locked
    def _meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row is not None else None

    @property
    def schema_version(self) -> int:
        raw = self._meta("schema_version")
        try:
            return int(raw) if raw is not None else 1
        except ValueError:
            return 1

    @property
    def is_legacy(self) -> bool:
        return self.schema_version < SCHEMA_VERSION

    @property
    def ledger_id(self) -> str:
        return self._meta("ledger_id") or ""

    # ---------- 追加 ----------

    def append(
        self,
        case_id: str,
        actor: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        payload = sanitize(payload or {})
        ts = ts or now_iso()
        body = {"case_id": case_id, "ts": ts, "actor": actor, "event_type": event_type, "payload": payload}
        canonical = json.dumps(body, ensure_ascii=False, sort_keys=True)
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with self._tx():
            row = self.conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = row["hash"] if row else "GENESIS"
            digest = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
            cur = self.conn.execute(
                "INSERT INTO events (case_id, ts, actor, event_type, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (case_id, ts, actor, event_type, payload_json, prev_hash, digest),
            )
            seq = cur.lastrowid
        return {**body, "seq": seq, "prev_hash": prev_hash, "hash": digest}

    @_locked
    def events(self, case_id: str | None = None) -> list[dict[str, Any]]:
        if case_id:
            rows = self.conn.execute("SELECT * FROM events WHERE case_id=? ORDER BY seq", (case_id,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM events ORDER BY seq").fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "seq": r["seq"],
                    "case_id": r["case_id"],
                    "ts": r["ts"],
                    "actor": r["actor"],
                    "event_type": r["event_type"],
                    "payload": json.loads(r["payload"]),
                    "prev_hash": r["prev_hash"],
                    "hash": r["hash"],
                }
            )
        return out

    # ---------- 案件快照 ----------

    def save_case(self, case: AuditCase) -> None:
        data = json.dumps(case_to_dict(case), ensure_ascii=False, sort_keys=True)
        digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
        status = case.status.value
        level = case.level.value if case.level else None
        decision = case.decision.value if case.decision else None
        with self._tx():
            # 仅此受控窗口允许写 cases 表（authorizer 按线程放行）
            self._local.allow_cases_write = True
            try:
                self.conn.execute(
                    """
                    INSERT INTO cases (case_id, status, level, decision, data, updated_at)
                    VALUES (?,?,?,?,?,?)
                    ON CONFLICT(case_id) DO UPDATE SET
                        status=excluded.status, level=excluded.level, decision=excluded.decision,
                        data=excluded.data, updated_at=excluded.updated_at
                    """,
                    (case.case_id, status, level, decision, data, now_iso()),
                )
            finally:
                self._local.allow_cases_write = False
            # 快照锚点：与案件行同一事务写入事件哈希链，快照一旦被改写即与锚点不一致
            self.append(
                case.case_id,
                "ledger",
                "CASE_SNAPSHOT",
                {"data_sha256": digest, "status": status, "level": level, "decision": decision},
            )

    @_locked
    def _snapshot_anchor(self, case_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT payload FROM events WHERE case_id=? AND event_type='CASE_SNAPSHOT' ORDER BY seq DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row["payload"])
        except (TypeError, json.JSONDecodeError):
            return None

    @_locked
    def verify_case_snapshot(self, case_id: str) -> bool:
        """校验 cases 行与其最新 CASE_SNAPSHOT 锚点一致；缺锚点或摘要不符返回 False。"""
        row = self.conn.execute(
            "SELECT case_id, status, level, decision, data FROM cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if row is None:
            return False
        anchor = self._snapshot_anchor(case_id)
        if anchor is None:
            return False
        digest = hashlib.sha256(row["data"].encode("utf-8")).hexdigest()
        if anchor.get("data_sha256") != digest:
            return False
        if anchor.get("status") != row["status"]:
            return False
        if anchor.get("level") != row["level"]:
            return False
        if anchor.get("decision") != row["decision"]:
            return False
        return True

    @_locked
    def load_case(self, case_id: str, verify: bool = True) -> AuditCase | None:
        row = self.conn.execute("SELECT data FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if row is None:
            return None
        if verify and not self.verify_case_snapshot(case_id):
            raise IntegrityError(f"案件快照完整性校验失败（疑似篡改）: {case_id}")
        return case_from_dict(json.loads(row["data"]))

    @_locked
    def all_cases(self, verify: bool = True) -> list[AuditCase]:
        rows = self.conn.execute("SELECT case_id, data FROM cases ORDER BY case_id").fetchall()
        cases: list[AuditCase] = []
        for r in rows:
            if verify and not self.verify_case_snapshot(r["case_id"]):
                raise IntegrityError(f"案件快照完整性校验失败（疑似篡改）: {r['case_id']}")
            cases.append(case_from_dict(json.loads(r["data"])))
        return cases

    # ---------- 全量校验（含外部锚点） ----------

    @_locked
    def verify_all(self, anchor_store: Any = None) -> dict[str, Any]:
        """一次校验：事件哈希链 + 全部案件快照锚点 + 外部锚点（如已配置）。"""
        legacy = self.is_legacy
        tampered: list[str] = []
        unanchored: list[str] = []
        checked = 0
        for (case_id,) in self.conn.execute("SELECT case_id FROM cases ORDER BY case_id").fetchall():
            checked += 1
            has_anchor = (
                self.conn.execute(
                    "SELECT 1 FROM events WHERE case_id=? AND event_type='CASE_SNAPSHOT' LIMIT 1", (case_id,)
                ).fetchone()
                is not None
            )
            if not has_anchor:
                if legacy:
                    unanchored.append(case_id)
                else:
                    tampered.append(case_id)
                continue
            if not self.verify_case_snapshot(case_id):
                tampered.append(case_id)
        chain_ok = self.verify_chain()
        store = anchor_store if anchor_store is not None else self._anchor_store
        anchor_check: dict[str, Any] | None = None
        if store is not None:
            try:
                anchor_check = store.verify(self)
            except Exception as exc:  # noqa: BLE001 - 外部锚点异常一律视为锚定校验失败
                anchor_check = {"ok": False, "records": 0, "verified": 0, "errors": [f"{type(exc).__name__}: {exc}"]}
        return {
            "chain_ok": chain_ok,
            "snapshots_ok": not tampered and not unanchored,
            "cases_checked": checked,
            "tampered_cases": tampered,
            "unanchored_cases": unanchored,
            "legacy_db": legacy,
            "needs_migration": legacy or bool(unanchored),
            "anchors_ok": anchor_check["ok"] if anchor_check is not None else None,
            "anchor_check": anchor_check,
        }

    @_locked
    def chain_head(self) -> str:
        """当前事件链头哈希，供外部锚定（异地只读备份/签名存证）。"""
        row = self.conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row["hash"] if row else "GENESIS"

    @_locked
    def chain_state(self) -> dict[str, Any]:
        """链状态摘要：序号/链头/事件数（外部锚定记录用）。"""
        row = self.conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        return {"seq": int(row["seq"]) if row else 0, "head": row["hash"] if row else "GENESIS", "event_count": int(count)}

    @_locked
    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for r in self.conn.execute("SELECT * FROM events ORDER BY seq"):
            canonical = json.dumps(
                {
                    "case_id": r["case_id"],
                    "ts": r["ts"],
                    "actor": r["actor"],
                    "event_type": r["event_type"],
                    "payload": json.loads(r["payload"]),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
            expected = hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != expected:
                return False
            prev = r["hash"]
        return True

    # ---------- 原子编号 ----------

    def next_case_id(self, prefix: str) -> str:
        """原子生成案件号 MS-<PREFIX>-NNNN（跨线程/进程不重号）。"""
        name = f"case:{prefix}"
        with self._tx():
            row = self.conn.execute("SELECT value FROM counters WHERE name=?", (name,)).fetchone()
            seq = int(row["value"]) if row is not None else 0
            if row is None:
                rows = self.conn.execute("SELECT case_id FROM cases WHERE case_id LIKE ?", (f"MS-{prefix}-%",)).fetchall()
                for r in rows:
                    try:
                        seq = max(seq, int(str(r["case_id"]).rsplit("-", 1)[1]))
                    except (ValueError, IndexError):
                        continue
            while True:
                seq += 1
                candidate = f"MS-{prefix}-{seq:04d}"
                exists = self.conn.execute("SELECT 1 FROM cases WHERE case_id=?", (candidate,)).fetchone()
                if exists is None:
                    break
            self.conn.execute(
                "INSERT INTO counters (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (name, seq),
            )
            return candidate

    # ---------- 并发锁 ----------

    def acquire_case_lock(self, case_id: str, owner: str, ttl_seconds: float = 30.0) -> str:
        """获取案件级互斥锁（跨进程）；已被持有时抛 ConcurrencyError。"""
        if not case_id or not str(owner).strip():
            raise ConcurrencyError("案件锁须提供 case_id 与 owner")
        ttl = float(ttl_seconds)
        if not (0 < ttl <= 600):
            raise ConcurrencyError("案件锁 TTL 须在 (0, 600] 秒内")
        token = secrets.token_hex(8)
        now = time.time()
        try:
            with self._tx():
                self.conn.execute("DELETE FROM case_locks WHERE expires_at <= ?", (now,))
                self.conn.execute(
                    "INSERT INTO case_locks (case_id, owner, token, acquired_at, expires_at) VALUES (?,?,?,?,?)",
                    (str(case_id), str(owner), token, now, now + ttl),
                )
        except sqlite3.IntegrityError as exc:
            holder = self.case_lock_holder(case_id)
            who = f"{holder['owner']}（到期 {holder['expires_at']}）" if holder else "未知持有者"
            raise ConcurrencyError(f"案件 {case_id} 正被其他操作处理: {who}") from exc
        return token

    def release_case_lock(self, case_id: str, token: str) -> bool:
        with self._tx():
            cur = self.conn.execute("DELETE FROM case_locks WHERE case_id=? AND token=?", (str(case_id), str(token)))
            return cur.rowcount == 1

    @_locked
    def case_lock_holder(self, case_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT case_id, owner, acquired_at, expires_at FROM case_locks WHERE case_id=?", (str(case_id),)).fetchone()
        if row is None:
            return None
        return {
            "case_id": row["case_id"],
            "owner": row["owner"],
            "acquired_at": datetime.fromtimestamp(row["acquired_at"]).isoformat(timespec="seconds"),
            "expires_at": datetime.fromtimestamp(row["expires_at"]).isoformat(timespec="seconds"),
        }

    # ---------- 幂等键 ----------

    @staticmethod
    def _idem_hash(key: str) -> str:
        return hashlib.sha256(str(key).encode("utf-8")).hexdigest()

    @staticmethod
    def _idem_check(row: sqlite3.Row, actor: str, op: str, fingerprint: str) -> None:
        if row["actor"] != actor or row["op"] != op or row["fingerprint"] != fingerprint:
            raise IdempotencyError("幂等键冲突：同一幂等键被用于不同的主体、操作或请求内容")

    @_locked
    def idempotency_lookup(self, key: str | None, actor: str, op: str, fingerprint: str) -> dict[str, Any] | None:
        """按幂等键查询既有结果；键相同但主体/操作/请求不同抛 IdempotencyError。"""
        if not key:
            return None
        self._validate_idem_key(key)
        row = self.conn.execute("SELECT * FROM idempotency WHERE key_hash=?", (self._idem_hash(key),)).fetchone()
        if row is None:
            return None
        self._idem_check(row, actor, op, fingerprint)
        try:
            return json.loads(row["result"])
        except json.JSONDecodeError:
            raise IdempotencyError("幂等记录损坏，拒绝重放")

    def idempotency_store(self, key: str | None, actor: str, op: str, fingerprint: str, result: dict[str, Any]) -> dict[str, Any]:
        """登记幂等结果并返回最终结果（并发同键时以先写入者为准，并校验指纹一致）。"""
        if not key:
            return result
        self._validate_idem_key(key)
        key_hash = self._idem_hash(key)
        with self._tx():
            self.conn.execute(
                "INSERT INTO idempotency (key_hash, actor, op, fingerprint, result, created_at) VALUES (?,?,?,?,?,?) ON CONFLICT(key_hash) DO NOTHING",
                (key_hash, actor, op, fingerprint, json.dumps(result, ensure_ascii=False, sort_keys=True), now_iso()),
            )
            row = self.conn.execute("SELECT * FROM idempotency WHERE key_hash=?", (key_hash,)).fetchone()
            self._idem_check(row, actor, op, fingerprint)
            return json.loads(row["result"])

    @staticmethod
    def _validate_idem_key(key: str) -> None:
        if not isinstance(key, str) or not key.strip() or len(key) > MAX_IDEMPOTENCY_KEY_CHARS:
            raise IdempotencyError(f"幂等键必须为非空字符串且不超过 {MAX_IDEMPOTENCY_KEY_CHARS} 字符")

    # ---------- 历史库识别与迁移 ----------

    @_locked
    def legacy_status(self) -> dict[str, Any]:
        """检查库版本与锚点覆盖情况（只读，不做任何修改）。"""
        report = self.verify_all()
        return {
            "schema_version": self.schema_version,
            "is_legacy": self.is_legacy,
            "needs_migration": report["needs_migration"],
            "events": len(self.events()),
            "cases": report["cases_checked"],
            "unanchored_cases": report["unanchored_cases"],
            "tampered_cases": report["tampered_cases"],
            "chain_ok": report["chain_ok"],
            "head": self.chain_head(),
        }

    def backfill_anchors(self, actor: str = "migration") -> dict[str, Any]:
        """显式迁移：为历史案件回填 CASE_SNAPSHOT 锚点并升级 schema 版本。

        注意：回填锚点只能证明「迁移时刻的 cases 行与锚点一致」，无法追溯迁移前是否被改过；
        需要更强保证应在迁移前比对外部留存的历史链头/备份，或使用 rebuild_legacy_ledger 重建。
        """
        backfilled = 0
        with self._tx():
            created_at = self._meta("created_at") or now_iso()
            ledger_id = self._meta("ledger_id") or ("ldg-" + secrets.token_hex(8))
            self.conn.execute("INSERT INTO meta (key, value) VALUES ('created_at', ?) ON CONFLICT(key) DO NOTHING", (created_at,))
            self.conn.execute("INSERT INTO meta (key, value) VALUES ('ledger_id', ?) ON CONFLICT(key) DO NOTHING", (ledger_id,))
            rows = self.conn.execute("SELECT case_id, status, level, decision, data FROM cases ORDER BY case_id").fetchall()
            for row in rows:
                has_anchor = self.conn.execute(
                    "SELECT 1 FROM events WHERE case_id=? AND event_type='CASE_SNAPSHOT' LIMIT 1", (row["case_id"],)
                ).fetchone()
                if has_anchor is not None:
                    continue
                digest = hashlib.sha256(row["data"].encode("utf-8")).hexdigest()
                self.append(
                    row["case_id"],
                    "ledger",
                    "CASE_SNAPSHOT",
                    {
                        "data_sha256": digest,
                        "status": row["status"],
                        "level": row["level"],
                        "decision": row["decision"],
                        "migrated": True,
                        "migration": "legacy-backfill",
                    },
                )
                backfilled += 1
            self.append(
                "__ledger__",
                actor,
                "LEGACY_ANCHOR_BACKFILL",
                {"cases": len(rows), "backfilled": backfilled, "schema_version": SCHEMA_VERSION},
            )
            self.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )
            self.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('migrated_at', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (now_iso(),)
            )
        report = self.verify_all()
        return {
            "migrated": "backfill",
            "schema_version": self.schema_version,
            "cases": len(rows),
            "backfilled": backfilled,
            "chain_ok": report["chain_ok"],
            "snapshots_ok": report["snapshots_ok"],
            "unanchored_cases": report["unanchored_cases"],
        }


def rebuild_legacy_ledger(src_path: str | Path, dest_path: str | Path) -> dict[str, Any]:
    """显式迁移：按原顺序重放事件重建新库，并为每个案件写入新锚点。

    仅当原库事件链校验通过时才允许重建；重放时逐条校验重算哈希与原哈希一致，
    任何不一致（链被改写或事件损坏）立即中止且不产生半成品库（写入临时文件后原子替换）。
    """
    src = Ledger(src_path)
    try:
        if not src.verify_chain():
            raise IntegrityError("原库事件哈希链校验失败，拒绝重建（请先保全证据并人工排查）")
        events = src.events()
        case_rows = src.conn.execute("SELECT case_id, data FROM cases ORDER BY case_id").fetchall()
        cases = [case_from_dict(json.loads(row["data"])) for row in case_rows]
        original_state = src.chain_state()
        original_legacy = src.legacy_status()
    finally:
        src.close()

    target = Path(dest_path)
    tmp = target.with_name(target.name + ".rebuild-tmp")
    for suffix in ("", "-journal", "-wal", "-shm"):
        Path(str(tmp) + suffix).unlink(missing_ok=True)
    fresh = Ledger(tmp)
    try:
        for event in events:
            replayed = fresh.append(event["case_id"], event["actor"], event["event_type"], event["payload"], ts=event["ts"])
            if replayed["hash"] != event["hash"]:
                raise IntegrityError(f"重放事件 #{event['seq']} 哈希不一致，原库事件链不可信，已中止重建")
        for case in cases:
            fresh.save_case(case)
        with fresh._tx():
            fresh.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )
            fresh.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('migrated_at', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (now_iso(),)
            )
            fresh.conn.execute(
                "INSERT INTO meta (key, value) VALUES ('migration_source', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (f"rebuild:{original_state['seq']}",),
            )
            fresh.append(
                "__ledger__",
                "migration",
                "LEGACY_LEDGER_REBUILT",
                {
                    "events_replayed": len(events),
                    "cases": len(cases),
                    "original_head": original_state["head"],
                    "original_legacy_db": original_legacy["is_legacy"],
                },
            )
        report = fresh.verify_all()
    except BaseException:
        fresh.close()
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(str(tmp) + suffix).unlink(missing_ok=True)
        raise
    fresh.close()
    target.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("-journal", "-wal", "-shm"):
        Path(str(target) + suffix).unlink(missing_ok=True)
    tmp.replace(target)
    return {
        "migrated": "rebuild",
        "dest": str(target),
        "events_replayed": len(events),
        "cases": len(cases),
        "original_head": original_state["head"],
        "chain_ok": report["chain_ok"],
        "snapshots_ok": report["snapshots_ok"],
    }
