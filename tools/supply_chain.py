"""供应链门禁入口：重建/校验 provider 锁定文件与 AIBOM（Ed25519 非对称签名）。

用法：
    python tools/supply_chain.py keygen --out keys/                 # 生成 Ed25519 密钥对（私钥 0600，不提交）
    python tools/supply_chain.py pin [--key priv.json] [--rotate-trust] [--trust trust.json]
                                                                    # 重建 provider_lock.json 与 aibom.lock.json
    python tools/supply_chain.py verify [--trust trust.json]        # 校验签名、文件哈希、依赖白名单与 provider 清单

pin 需要签名私钥（--key / MENSHEN_SUPPLY_CHAIN_KEY 或 KMS/HSM 桥接命令 MENSHEN_SUPPLY_CHAIN_SIGN_CMD）；
verify 只需可信公钥集（默认 menshen/supply_chain_trust.json，可用 --trust 或 MENSHEN_SUPPLY_CHAIN_TRUST 覆盖）。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from menshen import aibom, provider_lock, signing, supply_chain  # noqa: E402


def _opt(args: list[str], name: str) -> str | None:
    if name in args:
        idx = args.index(name)
        if idx + 1 >= len(args):
            raise ValueError(f"参数 {name} 缺少取值")
        return args[idx + 1]
    return None


def _keygen(args: list[str]) -> int:
    out_raw = _opt(args, "--out")
    if not out_raw:
        print(json.dumps({"ok": False, "error": "keygen 需要 --out <目录>"}, ensure_ascii=False))
        return 2
    out = Path(out_raw)
    out.mkdir(parents=True, exist_ok=True)
    key = signing.generate_keypair()
    private_path = signing.save_private_key(out / "supply_chain_private.json", key)
    trust_path = supply_chain.save_trust(signing.KeyStore.from_key(key), out / "supply_chain_trust.json")
    print(
        json.dumps(
            {
                "ok": True,
                "alg": key["alg"],
                "key_id": key["key_id"],
                "private_key": str(private_path),
                "trust_store": str(trust_path),
                "note": "私钥文件仅由签发方保管（权限 0600），禁止提交到代码库；验签方只需 trust_store 公钥集",
            },
            ensure_ascii=False,
        )
    )
    return 0


def main() -> int:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    cmd, rest = args[0], args[1:]
    try:
        if cmd == "keygen":
            return _keygen(rest)
        if cmd == "pin":
            key = _opt(rest, "--key")
            trust = _opt(rest, "--trust")
            rotate = "--rotate-trust" in rest
            signer = supply_chain.load_signer(key)
            supply_chain.ensure_trust(signer, path=trust, rotate=rotate)
            lock = provider_lock.pin(signer=signer)
            manifest = aibom.generate(signer=signer)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "alg": lock["alg"],
                        "key_id": lock["key_id"],
                        "pinned_providers": sorted(lock["providers"]),
                        "aibom_components": len(manifest["components"]),
                        "trust_fingerprint": supply_chain.trust_fingerprint(supply_chain.load_trust(trust)),
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        if cmd == "verify":
            trust_path = _opt(rest, "--trust")
            trust_store = supply_chain.load_trust(trust_path)
            provider_results = []
            ok = True
            for provider in provider_lock.builtin_providers():
                try:
                    manifest = provider_lock.verify_provider(provider, trust_store=trust_store)
                    provider_results.append({"name": manifest["name"], "ok": True})
                except Exception as exc:  # noqa: BLE001
                    ok = False
                    provider_results.append({"name": getattr(provider, "name", "?"), "ok": False, "error": str(exc)})
            aibom_result = aibom.verify(trust_store=trust_store)
            ok = ok and aibom_result["ok"]
            print(
                json.dumps(
                    {
                        "providers": provider_results,
                        "aibom": aibom_result,
                        "trust": supply_chain.trust_fingerprint(trust_store),
                        "ok": ok,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0 if ok else 1
    except (supply_chain.SupplyChainError, provider_lock.ProviderTrustError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
