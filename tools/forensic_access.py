"""按角色短时解密取证通道命令行。

用法：
    python tools/forensic_access.py roles
    python tools/forensic_access.py open --ledger out/menshen.db --store out/vault \
        --case-id MS-COR-0001 --actor u:auditor --role security_lead \
        --reason "申诉复核：核对原文" [--ttl 120] [--evidence-id MS-COR-0001-EV01] [--out forensic.json]

说明：
- 仅角色白名单内（默认 forensics_investigator / security_lead / compliance_reviewer）可申请；
- 授权一次性、短时（受角色上限约束），到期租约自动失效；访问与被拒均写入台账事件；
- 明文集默认输出到 stdout；指定 --out 时写入 JSON 文件（POSIX 权限 0600）且 stdout 只回元数据。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from menshen.forensics import ForensicChannel, describe_roles  # noqa: E402
from menshen.ledger import Ledger  # noqa: E402
from menshen.vault import ForensicAccessError, SubmissionStore, VaultError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forensic_access.py", description="门神按角色短时解密取证通道")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("roles", help="列出允许的角色、最大有效期与可见范围")
    op = sub.add_parser("open", help="申请一次性短时解密授权并读取送审原件")
    op.add_argument("--ledger", default=str(ROOT / "out" / "menshen.db"))
    op.add_argument("--store", default=str(ROOT / "out" / "vault"))
    op.add_argument("--case-id", required=True)
    op.add_argument("--actor", required=True)
    op.add_argument("--role", required=True)
    op.add_argument("--reason", required=True)
    op.add_argument("--ttl", type=int, default=None)
    op.add_argument("--evidence-id", action="append", default=None)
    op.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    if args.cmd == "roles":
        print(json.dumps(describe_roles(), ensure_ascii=False, indent=2))
        return 0
    if args.cmd != "open":
        parser.print_help()
        return 2

    ledger = Ledger(args.ledger)
    store = None
    try:
        try:
            store = SubmissionStore(args.store)
            channel = ForensicChannel(store, ledger)
            lease = channel.open(
                args.case_id,
                actor=args.actor,
                role=args.role,
                reason=args.reason,
                ttl_seconds=args.ttl,
            )
        except (VaultError, ForensicAccessError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 1
        try:
            texts = lease.evidence_texts()
            if args.evidence_id:
                missing = [eid for eid in args.evidence_id if eid not in texts]
                if missing:
                    print(json.dumps({"ok": False, "error": f"证据编号不存在或不在授权范围: {missing}"}, ensure_ascii=False))
                    return 1
                texts = {eid: texts[eid] for eid in args.evidence_id}
            result = {
                "ok": True,
                "case_id": lease.case_id,
                "actor": lease.actor,
                "role": lease.role,
                "scope": lease.scope,
                "grant_id": lease.grant.grant_id,
                "expires_at": lease.grant.expires_at,
                "remaining_seconds": lease.remaining_seconds,
                "evidence": texts,
            }
            if args.out:
                target = Path(args.out)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
                if os.name == "posix":
                    try:
                        os.chmod(target, 0o600)
                    except OSError:
                        pass
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "case_id": lease.case_id,
                            "role": lease.role,
                            "grant_id": lease.grant.grant_id,
                            "evidence_count": len(texts),
                            "written_to": str(target),
                            "warning": "文件含送审原件明文，请按涉密数据管理并及时清理",
                        },
                        ensure_ascii=False,
                    )
                )
            else:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        finally:
            lease.close()
    finally:
        if store is not None:
            store.close()
        ledger.close()


if __name__ == "__main__":
    sys.exit(main())
