"""链头外部锚定工具入口（签名存证 / 校验 / 只读备份导出）。

用法：
    python tools/anchor_ledger.py keygen --out out/anchors-keys
    python tools/anchor_ledger.py anchor --ledger out/menshen.db --store out/anchors [--key <private.json>]
    python tools/anchor_ledger.py verify --ledger out/menshen.db --store out/anchors [--keys <trusted_keys.json>]
    python tools/anchor_ledger.py export --ledger out/menshen.db --out out/backups/ledger-backup.json

建议由定时任务（cron / 计划任务）周期执行 anchor，并把锚定目录同步到异地只读存储；
verify 可只持公钥（--keys），不接触签名私钥。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from menshen.anchor import main as anchor_main  # noqa: E402

if __name__ == "__main__":
    sys.exit(anchor_main(sys.argv[1:]))
