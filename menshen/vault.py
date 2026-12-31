"""证据隔离区（内存）+ 送审材料加密对象存储（受控持久化，短时按需读取）。

整改 R-MS-02（Rule of Two）：
- 取证员把样本原文写入内存隔离区，审计单里的 Evidence 只保留编号/类型/来源/摘要/长度；
- 规则引擎（只读、无写权限）与判官（只读、无写权限）通过隔离区的专用视图读取原文；
- 主控（写台账/写报告）不读取也不持有任何原文，只处理结构化结果。

遗留边界收敛（送审材料不再“只在内存”）：
- `SubmissionStore` 把送审原件序列化后**加密**写入受控对象存储（`<root>/objects/`），
  索引库仅记录对象号、案件号、明文/密文摘要与字节数，不含原文与元数据明文；
- 加密构造（纯标准库）：SHAKE-256 派生密钥流做流加密 + HMAC-SHA256 先加密后认证（EtM），
  对象文件格式 `MSV1 | nonce(16) | ciphertext | tag(32)`，认证附加数据绑定对象号/案件号/密钥号；
- 主密钥来自 `MENSHEN_VAULT_KEY` 环境变量或独立密钥文件（0600，自动生成 32 字节），
  生产环境应改为 KMS/HSM 托管与信封加密（每对象数据密钥 + 主密钥包裹）；
- 读取必须持**短时、一次性、按需**的读取授权 `ReadGrant`：绑定对象、案件、调用主体、用途
  （appeal/reaudit/run/audit）与有效期（默认 300 秒、上限 900 秒），使用一次即作废；
- 进程重启后内存中的送审材料与隔离区均已释放，申诉/重审由主控按需申请读取授权，
  从加密对象存储恢复送审原件并重新取证，全程在台账留痕（仅对象号/摘要，不含原文）。
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from .models import AuditCase, Evidence, Submission, submission_from_dict, submission_to_dict

MAX_OBJECT_BYTES = 32 * 1024 * 1024
DEFAULT_GRANT_TTL_SECONDS = 300
MAX_GRANT_TTL_SECONDS = 900
GRANT_PURPOSES = frozenset({"appeal", "reaudit", "run", "audit", "forensic", "quarantine"})
STORE_SCHEMA = "menshen.submission_store/v1"
_OBJECT_MAGIC = b"MSV1"
_NONCE_BYTES = 16
_TAG_BYTES = 32
_ENC_ALG = "shake256-stream+hmac-sha256-etm/v1"


class VaultError(RuntimeError):
    pass


class VaultAccessError(VaultError):
    """读取授权缺失、过期、已使用，或加密对象损坏/摘要不符。"""


class ForensicAccessError(VaultAccessError):
    """按角色短时解密取证通道被拒（无权限 / 缺理由 / 超期 / 过期 / 证据不在角色范围）。"""


class EvidenceVault:
    """按证据编号保存原文；对外只提供按用途裁剪的只读视图。"""

    def __init__(self) -> None:
        self._items: dict[str, tuple[str, str]] = {}

    # ---------- 写入：仅取证员阶段调用 ----------
    def store(self, evidence_id: str, kind: str, content: str) -> None:
        self._items[evidence_id] = (kind, content)

    def purge(self, evidence_id: str | None = None) -> int:
        if evidence_id is None:
            n = len(self._items)
            self._items.clear()
            return n
        return 1 if self._items.pop(evidence_id, None) is not None else 0

    def purge_case(self, case_id: str) -> int:
        """释放某案件在内存隔离区中的全部原文（进程退出/释放时调用）。"""
        prefix = f"{case_id}-EV"
        doomed = [key for key in self._items if key.startswith(prefix)]
        for key in doomed:
            self._items.pop(key, None)
        return len(doomed)

    # ---------- 读取：按角色裁剪 ----------
    def rule_view(self, case: AuditCase) -> "RuleView":
        """规则引擎视图：只返回本案证据的只读副本（含原文）。"""
        copied: list[Evidence] = []
        for e in case.evidence:
            kind, text = self._items.get(e.evidence_id, (e.kind, ""))
            copied.append(replace(e, content=text))
        return RuleView(case.gate, copied)

    def judge_items(self, case: AuditCase) -> list[dict[str, Any]]:
        """判官视图：只给 sample_text 的编号与原文，不带元数据以外的上下文。"""
        return [
            {"evidence_id": e.evidence_id, "content": self._items.get(e.evidence_id, ("", ""))[1]}
            for e in case.evidence
            if e.kind == "sample_text"
        ]

    def text_of(self, evidence_id: str) -> str:
        """按证据编号读取原文（仅判官引用校验等受控路径使用，不对外输出）。"""
        return self._items.get(evidence_id, ("", ""))[1]

    def __len__(self) -> int:
        return len(self._items)


class RuleView:
    """规则检查函数的输入视图，字段与 AuditCase 兼容（gate / evidence）。"""

    def __init__(self, gate: Any, evidence: list[Evidence]):
        self.gate = gate
        self.evidence = evidence


# ---------- 加密对象存储 ----------


@dataclass(frozen=True)
class ReadGrant:
    """短时、一次性、按用途绑定的送审原件读取授权。"""

    grant_id: str
    object_id: str
    case_id: str
    actor: str
    purpose: str
    issued_at: str
    expires_at: str
    ttl_seconds: int
    key_id: str = ""
    role: str = ""


def _xor_bytes(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    return hashlib.shake_256(b"menshen-vault-stream|" + enc_key + nonce).digest(length)


def _derive_keys(master: bytes) -> tuple[bytes, bytes]:
    enc_key = hashlib.sha256(b"menshen-vault-enc|" + master).digest()
    mac_key = hashlib.sha256(b"menshen-vault-mac|" + master).digest()
    return enc_key, mac_key


def _key_id_of(master: bytes) -> str:
    return hashlib.sha256(master).hexdigest()[:8]


class SubmissionStore:
    """送审材料加密对象存储 + 读取授权登记（SQLite 索引 + 加密对象文件）。

    索引库连接按操作短时打开并立即关闭，避免长期占用文件句柄（Windows 下便于清理/迁移）。
    """

    def __init__(
        self,
        root: str | Path,
        key: bytes | None = None,
        key_path: str | Path | None = None,
        *,
        max_object_bytes: int = MAX_OBJECT_BYTES,
        clock: Callable[[], float] = time.time,
    ):
        self.root = Path(root)
        self.objects_dir = self.root / "objects"
        self.keys_dir = self.root / "keys"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self.max_object_bytes = int(max_object_bytes)
        if self.max_object_bytes <= 0:
            raise VaultError("max_object_bytes 必须为正整数")
        self._master = self._resolve_key(key, key_path)
        self.key_id = _key_id_of(self._master)
        self._enc_key, self._mac_key = _derive_keys(self._master)
        self._lock = threading.RLock()
        self._init_schema()

    @property
    def _index_path(self) -> Path:
        return self.root / "index.db"

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self._index_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            yield conn
        finally:
            conn.close()

    def _resolve_key(self, key: bytes | None, key_path: str | Path | None) -> bytes:
        if key is not None:
            raw = bytes(key)
            if len(raw) != 32:
                raise VaultError("送审存储主密钥必须为 32 字节")
            return raw
        env_key = os.environ.get("MENSHEN_VAULT_KEY", "").strip()
        if env_key:
            try:
                raw = bytes.fromhex(env_key)
            except ValueError as exc:
                raise VaultError("环境变量 MENSHEN_VAULT_KEY 必须为 64 位十六进制字符串") from exc
            if len(raw) != 32:
                raise VaultError("环境变量 MENSHEN_VAULT_KEY 必须为 32 字节")
            return raw
        path = Path(key_path) if key_path is not None else self.keys_dir / "master.key"
        if path.exists():
            try:
                raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
            except (OSError, ValueError) as exc:
                raise VaultError("送审存储主密钥文件不可读或格式非法") from exc
            if len(raw) != 32:
                raise VaultError("送审存储主密钥长度非法")
            return raw
        raw = secrets.token_bytes(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw.hex() + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return raw

    def _init_schema(self) -> None:
        with self._lock, self._db() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS objects (
                    object_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    plaintext_sha256 TEXT NOT NULL,
                    ciphertext_sha256 TEXT NOT NULL,
                    bytes INTEGER NOT NULL,
                    key_id TEXT NOT NULL,
                    alg TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_objects_case ON objects(case_id, created_at);
                CREATE TABLE IF NOT EXISTS grants (
                    grant_id TEXT PRIMARY KEY,
                    object_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    expires_ts REAL NOT NULL,
                    used_at TEXT
                );
                """
            )
            # 旧索引库迁移：补 role 列（绑定取证角色）
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(grants)").fetchall()}
            if "role" not in cols:
                conn.execute("ALTER TABLE grants ADD COLUMN role TEXT NOT NULL DEFAULT ''")

    def close(self) -> None:
        """保留接口：索引连接按操作短时打开，无长期连接需要关闭。"""
        return None

    @property
    def clock(self) -> Callable[[], float]:
        """只读时钟（取证通道等上层模块复用同一时间源，便于离线测试）。"""
        return self._clock

    # ---------- 写 ----------

    def put(self, case_id: str, submission: Submission) -> dict[str, Any]:
        """加密保存送审材料，返回可写入台账的对象描述（不含原文/元数据明文）。"""
        if not isinstance(submission, Submission):
            raise VaultError("仅接受 Submission 对象")
        if not case_id or not str(case_id).strip():
            raise VaultError("保存送审材料须提供案件号")
        try:
            plaintext = json.dumps(submission_to_dict(submission), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise VaultError("送审材料无法序列化") from exc
        if len(plaintext) > self.max_object_bytes:
            raise VaultError(f"送审材料超过加密对象大小上限 {self.max_object_bytes} 字节")
        object_id = "obj-" + secrets.token_hex(8)
        nonce = secrets.token_bytes(_NONCE_BYTES)
        plaintext_digest = hashlib.sha256(plaintext).hexdigest()
        aad = self._aad(object_id, case_id)
        ciphertext = _xor_bytes(plaintext, _keystream(self._enc_key, nonce, len(plaintext)))
        tag = hmac.new(self._mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
        blob = _OBJECT_MAGIC + nonce + ciphertext + tag
        ciphertext_digest = hashlib.sha256(blob).hexdigest()
        created_at = datetime.fromtimestamp(self._clock()).isoformat(timespec="seconds")
        target = self.objects_dir / f"{object_id}.bin"
        tmp = self.objects_dir / f".{object_id}.tmp"
        try:
            tmp.write_bytes(blob)
            os.replace(tmp, target)
        except OSError as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise VaultError(f"加密对象写入失败: {type(exc).__name__}") from exc
        with self._lock, self._db() as conn:
            conn.execute(
                "INSERT INTO objects (object_id, case_id, created_at, plaintext_sha256, ciphertext_sha256, bytes, key_id, alg) VALUES (?,?,?,?,?,?,?,?)",
                (object_id, str(case_id), created_at, plaintext_digest, ciphertext_digest, len(plaintext), self.key_id, _ENC_ALG),
            )
        return {
            "object_id": object_id,
            "case_id": str(case_id),
            "created_at": created_at,
            "plaintext_sha256": plaintext_digest,
            "ciphertext_sha256": ciphertext_digest,
            "bytes": len(plaintext),
            "key_id": self.key_id,
            "alg": _ENC_ALG,
        }

    def _aad(self, object_id: str, case_id: str) -> bytes:
        return f"menshen.vault/v1|{object_id}|{case_id}|{self.key_id}".encode("utf-8")

    # ---------- 读取授权 ----------

    def latest_object(self, case_id: str) -> dict[str, Any] | None:
        with self._lock, self._db() as conn:
            row = conn.execute(
                "SELECT * FROM objects WHERE case_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1", (str(case_id),)
            ).fetchone()
        return dict(row) if row is not None else None

    def object_info(self, case_id: str) -> dict[str, Any] | None:
        """返回案件最新送审对象的非敏感描述（供台账事件/报告引用）。"""
        row = self.latest_object(case_id)
        if row is None:
            return None
        return {
            "object_id": row["object_id"],
            "plaintext_sha256": row["plaintext_sha256"],
            "ciphertext_sha256": row["ciphertext_sha256"],
            "bytes": row["bytes"],
            "key_id": row["key_id"],
            "created_at": row["created_at"],
        }

    def issue_grant(
        self,
        case_id: str,
        *,
        actor: str,
        purpose: str = "appeal",
        ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        object_id: str | None = None,
        role: str = "",
    ) -> ReadGrant:
        """签发短时一次性读取授权：绑定对象、案件、主体、角色与用途。"""
        if purpose not in GRANT_PURPOSES:
            raise VaultAccessError(f"读取用途不在允许列表内: {purpose}")
        if not actor or not str(actor).strip():
            raise VaultAccessError("读取授权须绑定调用主体")
        if role is not None and not isinstance(role, str):
            raise VaultAccessError("读取授权角色必须为字符串")
        if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not (0 < ttl_seconds <= MAX_GRANT_TTL_SECONDS):
            raise VaultAccessError(f"读取授权有效期须在 (0, {MAX_GRANT_TTL_SECONDS}] 秒内")
        with self._lock, self._db() as conn:
            if object_id is None:
                row = conn.execute(
                    "SELECT object_id, key_id FROM objects WHERE case_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (str(case_id),),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT object_id, key_id FROM objects WHERE case_id=? AND object_id=?", (str(case_id), str(object_id))
                ).fetchone()
            if row is None:
                raise VaultAccessError(f"未找到案件 {case_id} 的加密送审对象")
            now_ts = self._clock()
            grant_id = "gnt-" + secrets.token_hex(8)
            issued_at = datetime.fromtimestamp(now_ts).isoformat(timespec="seconds")
            expires_at = datetime.fromtimestamp(now_ts + ttl_seconds).isoformat(timespec="seconds")
            conn.execute(
                "INSERT INTO grants (grant_id, object_id, case_id, actor, purpose, issued_at, expires_at, expires_ts, used_at, role) VALUES (?,?,?,?,?,?,?,?,NULL,?)",
                (grant_id, row["object_id"], str(case_id), str(actor).strip(), purpose, issued_at, expires_at, now_ts + ttl_seconds, (role or "").strip()),
            )
        return ReadGrant(
            grant_id=grant_id,
            object_id=row["object_id"],
            case_id=str(case_id),
            actor=str(actor).strip(),
            purpose=purpose,
            issued_at=issued_at,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            key_id=row["key_id"],
            role=(role or "").strip(),
        )

    def revoke_grant(self, grant_id: str) -> bool:
        with self._lock, self._db() as conn:
            cur = conn.execute("UPDATE grants SET used_at=? WHERE grant_id=? AND used_at IS NULL", (self._now_iso(), str(grant_id)))
            return cur.rowcount == 1

    def grant_status(self, grant_id: str) -> dict[str, Any] | None:
        with self._lock, self._db() as conn:
            row = conn.execute(
                "SELECT grant_id, object_id, case_id, actor, purpose, issued_at, expires_at, expires_ts, used_at, role FROM grants WHERE grant_id=?",
                (str(grant_id),),
            ).fetchone()
        if row is None:
            return None
        return {k: row[k] for k in row.keys() if k != "expires_ts"} | {"expired": row["expires_ts"] <= self._clock()}

    def _now_iso(self) -> str:
        return datetime.fromtimestamp(self._clock()).isoformat(timespec="seconds")

    # ---------- 按授权读取（短时、一次性） ----------

    def get(self, grant: ReadGrant | str) -> Submission:
        """按读取授权解密还原送审材料；授权过期/已用/绑定不符或密文被改一律失败。"""
        grant_id = grant.grant_id if isinstance(grant, ReadGrant) else str(grant)
        now_ts = self._clock()
        with self._lock, self._db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
                if row is None:
                    raise VaultAccessError("读取授权不存在")
                if isinstance(grant, ReadGrant) and (
                    grant.object_id != row["object_id"]
                    or grant.case_id != row["case_id"]
                    or grant.actor != row["actor"]
                    or grant.purpose != row["purpose"]
                    or (grant.role or "") != (row["role"] or "")
                ):
                    raise VaultAccessError("读取授权与登记记录不一致")
                if row["used_at"] is not None:
                    raise VaultAccessError("读取授权已使用（一次性授权不可重复使用）")
                if row["expires_ts"] <= now_ts:
                    raise VaultAccessError("读取授权已过期")
                cur = conn.execute(
                    "UPDATE grants SET used_at=? WHERE grant_id=? AND used_at IS NULL",
                    (datetime.fromtimestamp(now_ts).isoformat(timespec="seconds"), grant_id),
                )
                if cur.rowcount != 1:
                    raise VaultAccessError("读取授权已被并发消费")
                obj = conn.execute("SELECT * FROM objects WHERE object_id=?", (row["object_id"],)).fetchone()
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        if obj is None:
            raise VaultAccessError("送审对象不存在")
        plaintext = self._decrypt_object(obj)
        try:
            data = json.loads(plaintext.decode("utf-8"))
            submission = submission_from_dict(data)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
            raise VaultAccessError("送审对象内容格式非法") from exc
        return submission

    def _decrypt_object(self, obj: sqlite3.Row) -> bytes:
        path = self.objects_dir / f"{obj['object_id']}.bin"
        try:
            blob = path.read_bytes()
        except OSError as exc:
            raise VaultAccessError("加密送审对象不可读") from exc
        if hashlib.sha256(blob).hexdigest() != obj["ciphertext_sha256"]:
            raise VaultAccessError("加密送审对象校验失败（密文摘要不符）")
        if len(blob) < len(_OBJECT_MAGIC) + _NONCE_BYTES + _TAG_BYTES or not blob.startswith(_OBJECT_MAGIC):
            raise VaultAccessError("加密送审对象格式非法")
        nonce = blob[len(_OBJECT_MAGIC) : len(_OBJECT_MAGIC) + _NONCE_BYTES]
        ciphertext = blob[len(_OBJECT_MAGIC) + _NONCE_BYTES : -_TAG_BYTES]
        tag = blob[-_TAG_BYTES:]
        aad = self._aad(obj["object_id"], obj["case_id"])
        expected = hmac.new(self._mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise VaultAccessError("加密送审对象认证失败（密文或附加数据被篡改）")
        plaintext = _xor_bytes(ciphertext, _keystream(self._enc_key, nonce, len(ciphertext)))
        if hashlib.sha256(plaintext).hexdigest() != obj["plaintext_sha256"]:
            raise VaultAccessError("送审对象明文摘要不符")
        return plaintext

    def verify_object(self, object_id: str) -> bool:
        """校验对象完整性（解密到内存比对摘要，不返回内容；管理用途）。"""
        with self._lock, self._db() as conn:
            obj = conn.execute("SELECT * FROM objects WHERE object_id=?", (str(object_id),)).fetchone()
        if obj is None:
            return False
        try:
            self._decrypt_object(obj)
        except VaultAccessError:
            return False
        return True

    def purge_case(self, case_id: str) -> int:
        """删除案件全部送审对象与授权（数据删除请求/留存到期时使用）。"""
        with self._lock, self._db() as conn:
            rows = conn.execute("SELECT object_id FROM objects WHERE case_id=?", (str(case_id),)).fetchall()
            for row in rows:
                try:
                    (self.objects_dir / f"{row['object_id']}.bin").unlink(missing_ok=True)
                except OSError:
                    pass
            conn.execute("DELETE FROM grants WHERE case_id=?", (str(case_id),))
            conn.execute("DELETE FROM objects WHERE case_id=?", (str(case_id),))
        return len(rows)

    def stats(self) -> dict[str, Any]:
        with self._lock, self._db() as conn:
            objects = conn.execute("SELECT COUNT(*) FROM objects").fetchone()[0]
            cases = conn.execute("SELECT COUNT(DISTINCT case_id) FROM objects").fetchone()[0]
            grants = conn.execute("SELECT COUNT(*) FROM grants").fetchone()[0]
            unused = conn.execute("SELECT COUNT(*) FROM grants WHERE used_at IS NULL AND expires_ts > ?", (self._clock(),)).fetchone()[0]
        return {"objects": objects, "cases": cases, "grants": grants, "active_grants": unused, "key_id": self.key_id}
