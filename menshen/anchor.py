"""链头外部锚定：签名存证 + 只读备份，用于发现整链重算 / 截断 / 换库。

问题（遗留边界）：快照锚点与事件链都在同一个 SQLite 库里；攻击者若能改写库文件，
可以从创世事件开始重算整条哈希链并让 verify_all() 通过。

整改：`AnchorStore` 把 `ledger.chain_head()` 定期写入**库外**的追加式锚定日志
（`anchors.jsonl`），每条锚定记录包含 账本标识 / 序号 / 链头哈希 / 事件数 / 时间，
并用 Ed25519 私钥签名；记录之间再以 `prev_record_hash` 串成哈希链，防止删除中间记录。
- `verify(ledger)`：逐条比对「序号处的事件哈希」与「锚定记录的链头哈希」，
  整链重算、截断事件、替换账本（ledger_id 不符）都会被发现；
- `export_backup(ledger, path)`：把事件与案件快照导出为只读备份（POSIX 下 chmod 0444），
  可与锚定日志一并异地保存，用于事后恢复与比对；
- 签名私钥只由存证方持有，校验方可只持公钥（`trusted_keys.json`）。

CLI:
    python -m menshen.anchor keygen --out <dir>
    python -m menshen.anchor anchor --ledger <db> --store <dir> [--key <private.json>]
    python -m menshen.anchor verify --ledger <db> --store <dir> [--keys <trusted_keys.json>]
    python -m menshen.anchor export --ledger <db> --out <backup.json>
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import signing
from .signing import KeyStore, SignatureError, load_private_key, public_of, sign_payload

ANCHOR_SCHEMA = "menshen.anchor/v1"
BACKUP_SCHEMA = "menshen.ledger_backup/v1"
LOG_NAME = "anchors.jsonl"


class AnchorError(RuntimeError):
    """外部锚定日志损坏、签名无效或锚定失败。"""


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _record_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(body)).hexdigest()


class AnchorStore:
    """库外锚定日志（追加式 JSONL + Ed25519 签名 + 记录哈希链）。"""

    def __init__(
        self,
        directory: str | Path,
        private_key: dict[str, Any] | None = None,
        public_keys: KeyStore | str | Path | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.log_path = self.directory / LOG_NAME
        self._clock = clock
        self._private = private_key
        if public_keys is None:
            if private_key is not None:
                self._keys: KeyStore | None = KeyStore.from_key(private_key)
            else:
                self._keys = None
        elif isinstance(public_keys, KeyStore):
            self._keys = public_keys
        else:
            try:
                self._keys = KeyStore.load(public_keys)
            except (OSError, ValueError, json.JSONDecodeError, SignatureError) as exc:
                raise AnchorError(f"锚定校验公钥集不可读: {exc}") from exc

    # ---------- 写入 ----------

    def anchor(self, ledger: Any) -> dict[str, Any]:
        """把账本当前链头写入外部锚定日志（需持签名私钥）。"""
        if self._private is None:
            raise AnchorError("未配置锚定签名私钥，无法写入外部锚点")
        try:
            existing = self.records()
        except AnchorError:
            raise
        ledger_id = getattr(ledger, "ledger_id", "") or ""
        if not ledger_id:
            raise AnchorError("账本缺少 ledger_id（历史库请先显式迁移后再锚定）")
        state = ledger.chain_state()
        prev_hash = existing[-1]["record_hash"] if existing else "GENESIS"
        body = {
            "schema": ANCHOR_SCHEMA,
            "anchor_id": "anc-" + secrets.token_hex(8),
            "ledger_id": ledger_id,
            "seq": int(state["seq"]),
            "head_hash": str(state["head"]),
            "event_count": int(state["event_count"]),
            "created_at": datetime.fromtimestamp(self._clock()).isoformat(timespec="seconds"),
            "signer_key_id": self._private.get("key_id") or public_of(self._private)["key_id"],
            "prev_record_hash": prev_hash,
        }
        record = {**body, "record_hash": _record_hash(body)}
        record["signature"] = sign_payload(self._private, body)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self.log_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return record

    # ---------- 读取与校验 ----------

    def records(self) -> list[dict[str, Any]]:
        """读取并校验锚定日志（记录哈希链 + 签名 + 字段类型），任何异常抛 AnchorError。"""
        if not self.log_path.exists():
            return []
        try:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise AnchorError(f"锚定日志不可读: {type(exc).__name__}") from exc
        out: list[dict[str, Any]] = []
        prev = "GENESIS"
        for idx, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AnchorError(f"锚定日志第 {idx} 行不是合法 JSON") from exc
            if not isinstance(record, dict) or record.get("schema") != ANCHOR_SCHEMA:
                raise AnchorError(f"锚定日志第 {idx} 行 schema 不受支持")
            expected = {k: v for k, v in record.items() if k not in ("record_hash", "signature")}
            if record.get("record_hash") != _record_hash(expected):
                raise AnchorError(f"锚定日志第 {idx} 行记录哈希校验失败（疑似篡改）")
            if record.get("prev_record_hash") != prev:
                raise AnchorError(f"锚定日志第 {idx} 行前序哈希断裂（疑似删除/重排记录）")
            if not isinstance(record.get("seq"), int) or not isinstance(record.get("event_count"), int):
                raise AnchorError(f"锚定日志第 {idx} 行字段类型非法")
            if self._keys is None:
                raise AnchorError("未配置锚定校验公钥集，无法验签")
            try:
                self._keys.verify(record.get("signer_key_id", ""), expected, str(record.get("signature", "")))
            except SignatureError as exc:
                raise AnchorError(f"锚定日志第 {idx} 行签名校验失败: {exc}") from exc
            out.append(record)
            prev = record["record_hash"]
        return out

    def verify(self, ledger: Any) -> dict[str, Any]:
        """校验账本与外部锚定日志一致（能发现整链重算、截断与换库）。"""
        try:
            records = self.records()
        except AnchorError as exc:
            return {"ok": False, "records": 0, "verified": 0, "anchored": False, "errors": [str(exc)], "latest": None}
        errors: list[str] = []
        verified = 0
        ledger_id = getattr(ledger, "ledger_id", "") or ""
        for record in records:
            if record.get("ledger_id") != ledger_id:
                errors.append(f"锚点 {record.get('anchor_id')} 属于其他账本（ledger_id 不一致，疑似换库）")
                continue
            seq = int(record["seq"])
            row = ledger.conn.execute("SELECT hash FROM events WHERE seq=?", (seq,)).fetchone()
            if row is None:
                errors.append(f"账本缺少锚定序号 {seq} 处的事件（疑似截断历史）")
                continue
            if row["hash"] != record["head_hash"]:
                errors.append(f"序号 {seq} 处事件哈希与外部锚点不一致（疑似整链重算或改写历史）")
                continue
            verified += 1
        state = ledger.chain_state() if hasattr(ledger, "chain_state") else {"seq": 0}
        latest = records[-1] if records else None
        return {
            "ok": not errors,
            "records": len(records),
            "verified": verified,
            "anchored": bool(records),
            "latest_anchor_seq": latest["seq"] if latest else None,
            "ledger_seq": state.get("seq"),
            "latest": latest,
            "errors": errors,
        }

    # ---------- 只读备份 ----------

    def export_backup(self, ledger: Any, path: str | Path) -> dict[str, Any]:
        """导出全量事件与案件快照的只读备份，并写入当前链头摘要。"""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        cases = [
            {
                "case_id": row["case_id"],
                "status": row["status"],
                "level": row["level"],
                "decision": row["decision"],
                "data": row["data"],
                "updated_at": row["updated_at"],
            }
            for row in ledger.conn.execute("SELECT * FROM cases ORDER BY case_id").fetchall()
        ]
        state = ledger.chain_state()
        backup = {
            "schema": BACKUP_SCHEMA,
            "exported_at": datetime.fromtimestamp(self._clock()).isoformat(timespec="seconds"),
            "ledger_id": getattr(ledger, "ledger_id", ""),
            "state": state,
            "chain_ok": ledger.verify_chain(),
            "events": ledger.events(),
            "cases": cases,
        }
        raw = json.dumps(backup, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
        target.write_text(raw, encoding="utf-8", newline="\n")
        try:
            os.chmod(target, 0o444)
        except OSError:
            pass
        return {
            "path": str(target),
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "events": len(backup["events"]),
            "cases": len(cases),
            "head": state["head"],
        }


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    def opt(name: str, default: str | None = None) -> str | None:
        if name in args:
            idx = args.index(name)
            if idx + 1 < len(args):
                return args[idx + 1]
        return default

    if not args:
        print(__doc__)
        return 2
    cmd = args[0]
    try:
        if cmd == "keygen":
            out = opt("--out")
            if not out:
                print("缺少 --out")
                return 2
            key = signing.generate_keypair()
            private_path = signing.save_private_key(Path(out) / "anchor_private.json", key)
            public_path = KeyStore.from_key(key).save(Path(out) / "trusted_keys.json")
            print(json.dumps({"key_id": key["key_id"], "private_key": str(private_path), "trusted_keys": str(public_path)}, ensure_ascii=False))
            return 0
        from .ledger import Ledger

        ledger_db = opt("--ledger")
        if not ledger_db:
            print("缺少 --ledger")
            return 2
        if cmd == "anchor":
            store_dir = opt("--store")
            key_path = opt("--key")
            if not store_dir:
                print("缺少 --store")
                return 2
            private_key = load_private_key(key_path) if key_path else signing.dev_keypair()
            ledger = Ledger(ledger_db)
            try:
                record = AnchorStore(store_dir, private_key=private_key).anchor(ledger)
            finally:
                ledger.close()
            print(json.dumps({k: record[k] for k in ("anchor_id", "seq", "head_hash", "event_count", "created_at", "signer_key_id")}, ensure_ascii=False))
            return 0
        if cmd == "verify":
            store_dir = opt("--store")
            keys_path = opt("--keys")
            if not store_dir:
                print("缺少 --store")
                return 2
            if not keys_path:
                print(json.dumps({"ok": False, "error": "缺少 --keys：校验必须提供可信公钥集"}, ensure_ascii=False))
                return 2
            public_keys = KeyStore.load(keys_path)
            ledger = Ledger(ledger_db)
            try:
                result = AnchorStore(store_dir, public_keys=public_keys).verify(ledger)
            finally:
                ledger.close()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["ok"] else 1
        if cmd == "export":
            out = opt("--out")
            if not out:
                print("缺少 --out")
                return 2
            ledger = Ledger(ledger_db)
            try:
                result = AnchorStore(Path(out).parent).export_backup(ledger, out)
            finally:
                ledger.close()
            print(json.dumps(result, ensure_ascii=False))
            return 0
    except (AnchorError, OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
