"""追加式审计台账：事件哈希链 + 案件快照锚定（SQLite）。只增不改。

整改 R-MS-03：案件快照不再游离于哈希链之外。
- 每次 save_case 先算快照摘要（sha256(canonical data)），写入 cases 后在同一事件链
  追加 CASE_SNAPSHOT 事件（含 data_sha256 与 status/level/decision 摘要）。
- verify_case_snapshot() 用最新 CASE_SNAPSHOT 锚点比对快照内容与三列摘要；
- load_case()/all_cases() 默认校验，失败抛 IntegrityError（告警并拒绝返回被篡改快照）；
- verify_all() 一次校验事件链 + 全部快照。外部锚定可用 chain_head() 另存异地。
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import AuditCase, case_from_dict, case_to_dict
from .redact import sanitize


class IntegrityError(RuntimeError):
    """台账或案件快照完整性校验失败（疑似篡改）。"""


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


class Ledger:
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # 允许网关等上层服务从工作线程使用同一连接；并发访问由上层（如 Gateway）串行化
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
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
            """
        )
        self.conn.commit()

    def close(self) -> None:
        """关闭数据库连接（测试与优雅退出用；关闭后不可再读写）。"""
        self.conn.close()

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
        row = self.conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["hash"] if row else "GENESIS"
        body = {"case_id": case_id, "ts": ts, "actor": actor, "event_type": event_type, "payload": payload}
        canonical = json.dumps(body, ensure_ascii=False, sort_keys=True)
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        digest = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
        cur = self.conn.execute(
            "INSERT INTO events (case_id, ts, actor, event_type, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
            (case_id, ts, actor, event_type, payload_json, prev_hash, digest),
        )
        self.conn.commit()
        return {**body, "seq": cur.lastrowid, "prev_hash": prev_hash, "hash": digest}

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

    def save_case(self, case: AuditCase) -> None:
        data = json.dumps(case_to_dict(case), ensure_ascii=False, sort_keys=True)
        digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
        status = case.status.value
        level = case.level.value if case.level else None
        decision = case.decision.value if case.decision else None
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
        self.conn.commit()
        # 快照锚点：写入同一事件哈希链，快照一旦被改写即与锚点不一致
        self.append(
            case.case_id,
            "ledger",
            "CASE_SNAPSHOT",
            {"data_sha256": digest, "status": status, "level": level, "decision": decision},
        )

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

    def load_case(self, case_id: str, verify: bool = True) -> AuditCase | None:
        row = self.conn.execute("SELECT data FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if row is None:
            return None
        if verify and not self.verify_case_snapshot(case_id):
            raise IntegrityError(f"案件快照完整性校验失败（疑似篡改）: {case_id}")
        return case_from_dict(json.loads(row["data"]))

    def all_cases(self, verify: bool = True) -> list[AuditCase]:
        rows = self.conn.execute("SELECT case_id, data FROM cases ORDER BY case_id").fetchall()
        cases: list[AuditCase] = []
        for r in rows:
            if verify and not self.verify_case_snapshot(r["case_id"]):
                raise IntegrityError(f"案件快照完整性校验失败（疑似篡改）: {r['case_id']}")
            cases.append(case_from_dict(json.loads(r["data"])))
        return cases

    def verify_all(self) -> dict[str, Any]:
        """一次校验：事件哈希链 + 全部案件快照锚点。"""
        tampered: list[str] = []
        checked = 0
        for (case_id,) in self.conn.execute("SELECT case_id FROM cases ORDER BY case_id"):
            checked += 1
            if not self.verify_case_snapshot(case_id):
                tampered.append(case_id)
        return {
            "chain_ok": self.verify_chain(),
            "snapshots_ok": not tampered,
            "cases_checked": checked,
            "tampered_cases": tampered,
        }

    def chain_head(self) -> str:
        """当前事件链头哈希，供外部锚定（异地只读备份/签名存证）。"""
        row = self.conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row["hash"] if row else "GENESIS"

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
