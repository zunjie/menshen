"""历史台账迁移工具（显式、可审计；不做隐式自动改写）。

背景：修复前生成的台账（无 meta.schema_version、案件无 CASE_SNAPSHOT 锚点）会被
verify_all() 判为未锚定（legacy_db=true、unanchored_cases 非空），需要显式迁移：

    python tools/migrate_ledger.py check   --db out/menshen.db
    python tools/migrate_ledger.py backfill --db out/menshen.db --confirm
    python tools/migrate_ledger.py rebuild  --db out/menshen.db --dest out/menshen.rebuilt.db --confirm

- check   ：只读检查库版本、链完整性、锚点覆盖与是否需迁移；
- backfill：为历史案件回填 CASE_SNAPSHOT 锚点并升级 schema 版本（追加 LEGACY_ANCHOR_BACKFILL 事件）。
  只能证明“迁移时刻 cases 行与锚点一致”，不能追溯迁移前是否被改过；
- rebuild ：原库事件链校验通过后，按原顺序重放全部事件重建新库并为每个案件写入新锚点
  （逐条校验重算哈希与原哈希一致，不一致立即中止；新库写临时文件后原子替换），
  适合需要“干净新库 + 新锚点”的交付场景。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from menshen import ledger as ledger_mod  # noqa: E402
from menshen.ledger import IntegrityError, Ledger  # noqa: E402


def _parse(args: list[str]) -> dict[str, str | bool]:
    opts: dict[str, str | bool] = {}
    i = 0
    while i < len(args):
        token = args[i]
        if token.startswith("--"):
            key = token[2:]
            if key == "confirm":
                opts[key] = True
                i += 1
            elif i + 1 < len(args):
                opts[key] = args[i + 1]
                i += 2
            else:
                raise SystemExit(f"选项 {token} 缺少取值")
        else:
            i += 1
    return opts


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(__doc__)
        return 2
    cmd, rest = args[0], args[1:]
    opts = _parse(rest)
    db = opts.get("db")
    if not db:
        print(json.dumps({"error": "缺少 --db"}, ensure_ascii=False))
        return 2
    if cmd == "check":
        ledger = Ledger(db)
        try:
            status = ledger.legacy_status()
        finally:
            ledger.close()
        print(json.dumps({"command": "check", "db": str(db), **status}, ensure_ascii=False, indent=2))
        healthy = (not status["needs_migration"]) and status["chain_ok"] and not status["tampered_cases"]
        if status["tampered_cases"]:
            print("提示：存在被篡改的案件快照，backfill 不会修复被篡改数据，请先保全证据并人工核查。", file=sys.stderr)
        return 0 if healthy else 1
    if cmd == "backfill":
        if not opts.get("confirm"):
            print(json.dumps({"error": "backfill 会向台账追加锚点事件，需显式 --confirm"}, ensure_ascii=False))
            return 2
        ledger = Ledger(db)
        try:
            before = ledger.legacy_status()
            if before["tampered_cases"]:
                print(json.dumps({"error": "存在快照与锚点不一致的案件，拒绝回填", "tampered_cases": before["tampered_cases"]}, ensure_ascii=False))
                return 1
            result = ledger.backfill_anchors()
            after = ledger.verify_all()
        finally:
            ledger.close()
        print(json.dumps({"command": "backfill", "db": str(db), "before": before, "result": result, "verify_all": after}, ensure_ascii=False, indent=2, default=str))
        return 0 if result["chain_ok"] and result["snapshots_ok"] else 1
    if cmd == "rebuild":
        dest = opts.get("dest")
        if not dest:
            print(json.dumps({"error": "缺少 --dest"}, ensure_ascii=False))
            return 2
        if Path(dest).resolve() == Path(str(db)).resolve():
            print(json.dumps({"error": "rebuild 目标不能与原库为同一文件"}, ensure_ascii=False))
            return 2
        if Path(dest).exists():
            print(json.dumps({"error": f"目标库已存在，请先移走或改名: {dest}"}, ensure_ascii=False))
            return 2
        if not opts.get("confirm"):
            print(json.dumps({"error": "rebuild 会生成新库，需显式 --confirm"}, ensure_ascii=False))
            return 2
        try:
            result = ledger_mod.rebuild_legacy_ledger(db, dest)
        except IntegrityError as exc:
            print(json.dumps({"command": "rebuild", "error": str(exc)}, ensure_ascii=False))
            return 1
        print(json.dumps({"command": "rebuild", **result}, ensure_ascii=False, indent=2))
        return 0 if result["chain_ok"] and result["snapshots_ok"] else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
