"""Provider 供应链锁定：白名单 + 适配器源码哈希 + 清单签名 + 出口白名单（整改 R-MS-11）。

- ``provider_lock.json`` 记录允许接入的 provider 清单及其 Ed25519 签名；
- 签名密钥由 ``menshen.supply_chain`` 管理（本地 0600 私钥、环境变量种子或 KMS/HSM 桥接命令），
  不再使用 HMAC 开发占位密钥；
- 验签只依赖可信公钥集（``menshen/supply_chain_trust.json``，可用环境变量
  ``MENSHEN_SUPPLY_CHAIN_TRUST`` 或参数指向受保护副本）；
- Gatekeeper 启动时与每次覆盖调用前校验；不通过即拒绝（默认 provider 拒绝启动，
  运行期覆盖 provider 拒绝调用并降级 L2 人工复核）；
- 锁定值变化必须走变更流程：重新生成锁定文件 → 重跑红队回归 → 重新生成 AIBOM。

CLI:
    python -m menshen.provider_lock --pin [--key <private.json>] [--rotate-trust]
    python -m menshen.provider_lock --verify [--trust <trust.json>]
"""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from . import supply_chain
from .signing import KeyStore, SignatureError, canonical_json, verify_payload  # noqa: F401 (canonical_json 兼容导出)

LOCK_PATH = Path(__file__).with_name("provider_lock.json")
LOCK_SCHEMA = "menshen.provider_lock/v2"
LEGACY_LOCK_SCHEMAS = frozenset({"menshen.provider_lock/v1"})


class ProviderTrustError(RuntimeError):
    """provider 未通过供应链校验（未登记 / 版本漂移 / 清单被篡改 / 出口未声明）。"""


def canonical(obj: Any) -> str:
    return canonical_json(obj).decode("utf-8")


def manifest_digest(manifest: dict[str, Any]) -> str:
    import hashlib

    return hashlib.sha256(canonical_json(manifest)).hexdigest()


def validate_manifest(manifest: dict[str, Any]) -> None:
    """结构性校验：字段齐全、离线不声明出口、联网必须声明出口白名单。"""
    if not isinstance(manifest, dict):
        raise ProviderTrustError("provider 清单格式非法")
    for key in ("name", "version", "model", "adapter_sha256"):
        value = manifest.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ProviderTrustError(f"provider 清单缺少字段: {key}")
    if manifest.get("adapter_sha256") == "unknown":
        raise ProviderTrustError("provider 适配器源码哈希不可得")
    network = manifest.get("network")
    if not isinstance(network, bool):
        raise ProviderTrustError("provider 清单缺少 network 布尔声明")
    allow = manifest.get("egress_allowlist")
    if not isinstance(allow, list) or not all(isinstance(h, str) and h.strip() for h in allow):
        raise ProviderTrustError("provider 清单 egress_allowlist 格式非法")
    if network and not allow:
        raise ProviderTrustError("网络型 provider 未声明出口白名单（egress_allowlist 为空）")
    if not network and allow:
        raise ProviderTrustError("离线 provider 不得声明出口白名单")


def _entry_payload(manifest: dict[str, Any], digest: str) -> dict[str, Any]:
    return {"manifest": manifest, "manifest_digest": digest}


def _verify_signature(trust: KeyStore, key_id: str, payload: Any, signature: Any, label: str) -> None:
    if not isinstance(signature, str) or len(signature) != 128:
        raise ProviderTrustError(f"{label}签名缺失或长度非法（疑似被篡改）")
    try:
        trust.verify(key_id, payload, signature, at=datetime.now().isoformat(timespec="seconds"))
    except SignatureError as exc:
        raise ProviderTrustError(f"{label}签名校验失败（疑似被篡改）: {exc}") from exc


def _load_lock(lock_path: Path, trust_store: KeyStore | None = None) -> tuple[dict[str, Any], KeyStore]:
    try:
        lock = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProviderTrustError(f"provider 锁定文件不可读: {exc}") from exc
    if not isinstance(lock, dict):
        raise ProviderTrustError("provider 锁定文件格式非法")
    schema = lock.get("schema")
    if schema in LEGACY_LOCK_SCHEMAS:
        raise ProviderTrustError("provider 锁定文件为旧版 HMAC 格式（不再受信任），请使用非对称签名重新 pin")
    if schema != LOCK_SCHEMA:
        raise ProviderTrustError("provider 锁定文件 schema 不受支持")
    providers = lock.get("providers")
    if not isinstance(providers, dict):
        raise ProviderTrustError("provider 锁定文件缺少 providers")
    key_id = lock.get("key_id")
    if lock.get("alg") != supply_chain.ALG or not isinstance(key_id, str) or not key_id:
        raise ProviderTrustError("provider 锁定文件缺少非对称签名元数据（alg/key_id）")
    try:
        trust = trust_store if trust_store is not None else supply_chain.load_trust()
    except supply_chain.SupplyChainError as exc:
        raise ProviderTrustError(f"供应链可信公钥集不可用: {exc}") from exc
    unsigned = {k: v for k, v in lock.items() if k != "signature"}
    _verify_signature(trust, key_id, unsigned, lock.get("signature"), "provider 锁定文件")
    return lock, trust


def verify_provider(
    provider: Any,
    lock_path: str | Path = LOCK_PATH,
    *,
    trust_store: KeyStore | None = None,
) -> dict[str, Any]:
    """校验 provider 是否在锁定白名单内且清单未被篡改；返回 manifest。"""
    manifest_fn = getattr(provider, "manifest", None)
    if not callable(manifest_fn):
        raise ProviderTrustError("provider 未实现 manifest()，无法校验供应链来源")
    manifest = manifest_fn()
    validate_manifest(manifest)
    lock, trust = _load_lock(Path(lock_path), trust_store)
    entry = lock["providers"].get(manifest["name"])
    if entry is None:
        raise ProviderTrustError(f"provider 不在白名单: {manifest['name']}")
    if not isinstance(entry, dict):
        raise ProviderTrustError(f"provider 锁定条目格式非法: {manifest['name']}")
    entry_digest = entry.get("manifest_digest")
    entry_manifest = entry.get("manifest")
    if not isinstance(entry_manifest, dict):
        raise ProviderTrustError(f"provider 锁定条目缺少 manifest: {manifest['name']}")
    _verify_signature(
        trust,
        lock["key_id"],
        _entry_payload(entry_manifest, entry_digest),
        entry.get("signature"),
        f"provider 锁定条目（{manifest['name']}）",
    )
    if manifest_digest(manifest) != entry_digest:
        raise ProviderTrustError(
            f"provider 清单摘要与锁定值不一致（版本漂移或代码被修改）: {manifest['name']}"
        )
    return manifest


def build_lock(manifests: list[dict[str, Any]], signer: "supply_chain.Signer | None" = None) -> dict[str, Any]:
    """用非对称签名器构建锁定文件；未显式传入签名器时从环境/KMS 配置加载（缺失即拒绝）。"""
    signer = signer or supply_chain.load_signer()
    providers: dict[str, Any] = {}
    for manifest in manifests:
        validate_manifest(manifest)
        digest = manifest_digest(manifest)
        providers[manifest["name"]] = {
            "manifest": manifest,
            "manifest_digest": digest,
            "signature": signer.sign(_entry_payload(manifest, digest)),
        }
    body = {
        "schema": LOCK_SCHEMA,
        "alg": signer.alg,
        "key_id": signer.key_id,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "providers": providers,
    }
    return {**body, "signature": signer.sign(body)}


def builtin_providers() -> list[Any]:
    from .providers import StubJudgeProvider

    return [StubJudgeProvider()]


def pin(lock_path: str | Path = LOCK_PATH, signer: "supply_chain.Signer | None" = None) -> dict[str, Any]:
    manifests = [p.manifest() for p in builtin_providers()]
    lock = build_lock(manifests, signer=signer)
    Path(lock_path).write_text(json.dumps(lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return lock


def _parse_options(args: list[str], flags: tuple[str, ...]) -> tuple[str | None, dict[str, str], list[str]]:
    """极简参数解析：返回 (flag, {name: value}, unknown)。"""
    flag = None
    options: dict[str, str] = {}
    unknown: list[str] = []
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in flags and flag is None:
            flag = arg
            idx += 1
        elif arg.startswith("--") and idx + 1 < len(args):
            options[arg[2:]] = args[idx + 1]
            idx += 2
        else:
            unknown.append(arg)
            idx += 1
    return flag, options, unknown


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    flag, options, unknown = _parse_options(args, ("--pin", "--verify"))
    if flag is None or unknown:
        print(__doc__)
        return 2
    if flag == "--pin":
        try:
            signer = supply_chain.load_signer(options.get("key"))
            supply_chain.ensure_trust(signer, path=options.get("trust"), rotate=bool(options.get("rotate-trust")))
            lock = pin(signer=signer)
        except (supply_chain.SupplyChainError, ProviderTrustError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 1
        print(json.dumps({"pinned": sorted(lock["providers"]), "alg": lock["alg"], "key_id": lock["key_id"]}, ensure_ascii=False))
        return 0
    trust = None
    if "trust" in options:
        try:
            trust = supply_chain.load_trust(options["trust"])
        except supply_chain.SupplyChainError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 1
    failures = []
    results = []
    for provider in builtin_providers():
        try:
            manifest = verify_provider(provider, trust_store=trust)
            results.append({"name": manifest["name"], "manifest_digest": manifest_digest(manifest), "ok": True})
        except ProviderTrustError as exc:
            failures.append({"provider": getattr(provider, "name", "?"), "error": str(exc)})
            results.append({"name": getattr(provider, "name", "?"), "ok": False, "error": str(exc)})
    print(json.dumps({"results": results, "error_count": len(failures), "ok": not failures}, ensure_ascii=False, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
