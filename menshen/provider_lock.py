"""Provider 供应链锁定：白名单 + 适配器源码哈希 + 清单签名 + 出口白名单（整改 R-MS-11）。

- `provider_lock.json` 记录允许接入的 provider 清单及其签名；
- Gatekeeper 启动时与每次覆盖调用前校验；不通过即拒绝（默认 provider 拒绝启动，
  运行期覆盖 provider 拒绝调用并降级 L2 人工复核）；
- 锁定值变化必须走变更流程：重新生成锁定文件 → 重跑红队回归 → 重新生成 AIBOM。

CLI:
    python -m menshen.provider_lock --pin      # 按当前代码重建锁定文件
    python -m menshen.provider_lock --verify   # 校验锁定文件与内置 provider 是否一致
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

LOCK_PATH = Path(__file__).with_name("provider_lock.json")
LOCK_SCHEMA = "menshen.provider_lock/v1"
LOCK_HMAC_KEY = os.environ.get("MENSHEN_PROVIDER_LOCK_KEY", "menshen-dev-provider-lock-key")


class ProviderTrustError(RuntimeError):
    """provider 未通过供应链校验（未登记 / 版本漂移 / 清单被篡改 / 出口未声明）。"""


def canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sign(payload: Any, key: str | None = None) -> str:
    return hmac.new((key or LOCK_HMAC_KEY).encode("utf-8"), canonical(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def manifest_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(manifest).encode("utf-8")).hexdigest()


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


def _load_lock(lock_path: Path) -> dict[str, Any]:
    try:
        lock = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProviderTrustError(f"provider 锁定文件不可读: {exc}") from exc
    if lock.get("schema") != LOCK_SCHEMA:
        raise ProviderTrustError("provider 锁定文件 schema 不受支持")
    providers = lock.get("providers")
    if not isinstance(providers, dict):
        raise ProviderTrustError("provider 锁定文件缺少 providers")
    expected = sign(providers)
    if not hmac.compare_digest(str(lock.get("signature", "")), expected):
        raise ProviderTrustError("provider 锁定文件签名校验失败（疑似被篡改）")
    return lock


def verify_provider(provider: Any, lock_path: str | Path = LOCK_PATH) -> dict[str, Any]:
    """校验 provider 是否在锁定白名单内且清单未被篡改；返回 manifest。"""
    manifest_fn = getattr(provider, "manifest", None)
    if not callable(manifest_fn):
        raise ProviderTrustError("provider 未实现 manifest()，无法校验供应链来源")
    manifest = manifest_fn()
    validate_manifest(manifest)
    lock = _load_lock(Path(lock_path))
    entry = lock["providers"].get(manifest["name"])
    if entry is None:
        raise ProviderTrustError(f"provider 不在白名单: {manifest['name']}")
    entry_digest = entry.get("manifest_digest")
    entry_manifest = entry.get("manifest")
    if not isinstance(entry_manifest, dict) or not hmac.compare_digest(
        str(entry.get("signature", "")),
        sign({"manifest": entry_manifest, "manifest_digest": entry_digest}),
    ):
        raise ProviderTrustError(f"provider 锁定条目签名校验失败: {manifest['name']}")
    if manifest_digest(manifest) != entry_digest:
        raise ProviderTrustError(
            f"provider 清单摘要与锁定值不一致（版本漂移或代码被修改）: {manifest['name']}"
        )
    return manifest


def build_lock(manifests: list[dict[str, Any]]) -> dict[str, Any]:
    providers: dict[str, Any] = {}
    for manifest in manifests:
        validate_manifest(manifest)
        digest = manifest_digest(manifest)
        providers[manifest["name"]] = {
            "manifest": manifest,
            "manifest_digest": digest,
            "signature": sign({"manifest": manifest, "manifest_digest": digest}),
        }
    return {
        "schema": LOCK_SCHEMA,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "providers": providers,
        "signature": sign(providers),
    }


def builtin_providers() -> list[Any]:
    from .providers import StubJudgeProvider

    return [StubJudgeProvider()]


def pin(lock_path: str | Path = LOCK_PATH) -> dict[str, Any]:
    manifests = [p.manifest() for p in builtin_providers()]
    lock = build_lock(manifests)
    Path(lock_path).write_text(json.dumps(lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return lock


def main() -> int:
    args = sys.argv[1:]
    if args == ["--pin"]:
        lock = pin()
        print(json.dumps({"pinned": sorted(lock["providers"])}, ensure_ascii=False))
        return 0
    if args == ["--verify"]:
        failures = []
        results = []
        for provider in builtin_providers():
            try:
                manifest = verify_provider(provider)
                results.append({"name": manifest["name"], "manifest_digest": manifest_digest(manifest), "ok": True})
            except ProviderTrustError as exc:
                failures.append({"provider": getattr(provider, "name", "?"), "error": str(exc)})
                results.append({"name": getattr(provider, "name", "?"), "ok": False, "error": str(exc)})
        print(json.dumps({"results": results, "error_count": len(failures)}, ensure_ascii=False, indent=2))
        return 1 if failures else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
