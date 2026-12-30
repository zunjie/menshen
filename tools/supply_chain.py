"""供应链门禁入口：重建/校验 provider 锁定文件与 AIBOM。

用法：
    python tools/supply_chain.py pin      # 按当前代码重建 provider_lock.json 与 aibom.lock.json
    python tools/supply_chain.py verify   # 校验 provider 锁定文件、AIBOM 签名、文件哈希与依赖白名单
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from menshen import aibom, provider_lock  # noqa: E402


def main() -> int:
    args = sys.argv[1:]
    if args == ["pin"]:
        lock = provider_lock.pin()
        manifest = aibom.generate()
        print(json.dumps({"pinned_providers": sorted(lock["providers"]), "aibom_components": len(manifest["components"])}, ensure_ascii=False))
        return 0
    if args == ["verify"]:
        provider_results = []
        ok = True
        for provider in provider_lock.builtin_providers():
            try:
                manifest = provider_lock.verify_provider(provider)
                provider_results.append({"name": manifest["name"], "ok": True})
            except Exception as exc:  # noqa: BLE001
                ok = False
                provider_results.append({"name": getattr(provider, "name", "?"), "ok": False, "error": str(exc)})
        aibom_result = aibom.verify()
        ok = ok and aibom_result["ok"]
        print(json.dumps({"providers": provider_results, "aibom": aibom_result, "ok": ok}, ensure_ascii=False, indent=2))
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
