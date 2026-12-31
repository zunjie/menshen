"""AIBOM 独立门禁与流水线报告：校验签名/组件/依赖/provider，产出可归档报告与摘要。

用法：
    python tools/aibom_ci.py [--trust trust.json] [--package-dir menshen]
                             [--aibom aibom.lock.json] [--provider-lock provider_lock.json]
                             [--report aibom-report.json] [--summary-out aibom-summary.md]
                             [--attestation aibom-attestation.json] [--annotations]

特点：
    - 只需要可信公钥集，不需要签名私钥；任何配置/校验失败一律退出码 1（fail closed）；
    - 报告与摘要即使校验失败也会尽量落盘，供 CI artifact 归档与排障；
    - ``--annotations``（或 GITHUB_ACTIONS=true）额外输出 GitHub Actions 的 ``::error`` 注解；
    - ``--attestation`` 写出与 commit 绑定的 AIBOM 校验证明，内含报告规范化摘要。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from menshen import aibom, provider_lock, supply_chain  # noqa: E402

REPORT_SCHEMA = "menshen.aibom_ci/v1"
ATTESTATION_SCHEMA = "menshen.aibom_attestation/v1"
MIN_PYTHON = (3, 11)
PACKAGE_NAME = "menshen"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _git_commit() -> str:
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _canonical_digest(obj: Any) -> str:
    body = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _key_view(entry: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(entry, dict):
        return None
    return {
        "key_id": entry.get("key_id"),
        "alg": entry.get("alg"),
        "status": entry.get("status"),
        "issuer": entry.get("issuer", ""),
        "expires_at": entry.get("expires_at", ""),
    }


def _key_expired(entry: dict[str, Any], now: str) -> bool:
    expires_at = str(entry.get("expires_at", "") or "").strip()
    if not expires_at:
        return False
    try:
        return datetime.fromisoformat(now) >= datetime.fromisoformat(expires_at)
    except ValueError:
        return True


def build_report(
    *,
    package_dir: Path,
    aibom_path: Path,
    provider_lock_path: Path,
    trust_arg: str | None,
) -> dict[str, Any]:
    now = _now()
    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    def add_check(check_id: str, ok: bool, detail: str, error: str | None = None) -> None:
        checks.append({"id": check_id, "ok": bool(ok), "detail": detail})
        if not ok and error:
            errors.append(error)

    trust: Any = None
    trust_error: str | None = None
    trust_path = supply_chain.resolve_trust_path(trust_arg)
    try:
        trust = supply_chain.load_trust(trust_arg)
    except supply_chain.SupplyChainError as exc:
        trust_error = str(exc)
        add_check("trust_store", False, "可信公钥集不可读或非法", f"信任根不可用: {trust_error}")
    else:
        active_keys = [k for k in trust.public_keys() if k.get("status") == "active"]
        add_check(
            "trust_store",
            bool(active_keys),
            f"可信公钥集 {len(trust)} 把密钥，其中 active {len(active_keys)} 把",
            "可信公钥集没有可用（active）的验签公钥",
        )

    recorded = _read_json(aibom_path)
    result = aibom.verify(package_dir, aibom_path, trust_store=trust)
    signature_ok = bool(result.get("signature_ok"))
    key_id = result.get("key_id")
    added = list(result.get("added", []))
    removed = list(result.get("removed", []))
    changed = list(result.get("changed", []))
    third_party = list(result.get("third_party", []))
    providers_ok = bool(result.get("providers_ok"))
    components = result.get("components", 0)

    add_check(
        "aibom_signature",
        signature_ok,
        f"Ed25519 验签通过（key_id={key_id}）" if signature_ok else "AIBOM 签名未通过校验",
    )
    component_issue = bool(added or removed or changed) or not isinstance(components, int) or components <= 0
    if component_issue:
        parts = []
        if added:
            parts.append(f"新增未登记文件 {len(added)} 个")
        if removed:
            parts.append(f"清单内文件缺失 {len(removed)} 个")
        if changed:
            parts.append(f"内容变化 {len(changed)} 个")
        if not parts:
            parts.append("AIBOM 不可读或组件清单为空")
        add_check("aibom_components", False, "；".join(parts))
    else:
        add_check("aibom_components", True, f"登记 {components} 个组件，与工作区完全一致")

    dep_policy = ""
    if isinstance(recorded, dict):
        deps = recorded.get("dependencies")
        if isinstance(deps, dict):
            dep_policy = str(deps.get("policy", ""))
    dependencies_ok = not third_party and dep_policy == "stdlib-only"
    if dependencies_ok:
        add_check("aibom_dependencies", True, "依赖策略 stdlib-only，未发现第三方依赖")
    else:
        detail_parts = []
        if dep_policy != "stdlib-only":
            detail_parts.append(f"依赖策略异常: {dep_policy or '缺失'}")
        if third_party:
            detail_parts.append(f"第三方依赖: {third_party}")
        add_check("aibom_dependencies", False, "；".join(detail_parts))

    provider_names = list(recorded.get("providers", {}).keys()) if isinstance(recorded, dict) and isinstance(recorded.get("providers"), dict) else []
    if providers_ok:
        add_check("aibom_providers", True, f"{len(provider_names)} 个 provider 清单与锁定文件一致: {provider_names}")
    else:
        add_check("aibom_providers", False, "provider 清单与 provider_lock.json 不一致")

    provider_results: list[dict[str, Any]] = []
    if trust is not None:
        for provider in provider_lock.builtin_providers():
            name = getattr(provider, "name", "?")
            try:
                manifest = provider_lock.verify_provider(provider, provider_lock_path, trust_store=trust)
                provider_results.append({"name": manifest["name"], "ok": True})
            except provider_lock.ProviderTrustError as exc:
                provider_results.append({"name": name, "ok": False, "error": str(exc)})
                errors.append(f"provider 锁定校验失败（{name}）: {exc}")
        failed = [p for p in provider_results if not p["ok"]]
        add_check(
            "provider_lock",
            not failed,
            f"{len(provider_results)} 个 provider 锁定校验通过" if not failed else f"{len(failed)} 个 provider 校验失败",
        )
    else:
        add_check("provider_lock", False, "信任根不可用，无法校验 provider 锁定")

    signer_key = trust.get(str(key_id)) if trust is not None and key_id else None
    signer_view = _key_view(signer_key)
    key_ok = bool(signer_view and signer_view.get("status") == "active" and not _key_expired(signer_key or {}, now))
    if signer_view is None:
        key_detail = f"签名密钥 {key_id} 不在可信公钥集内"
    elif signer_view.get("status") != "active":
        key_detail = f"签名密钥 {key_id} 状态为 {signer_view.get('status')}（须为 active）"
    elif not key_ok:
        key_detail = f"签名密钥 {key_id} 已过期（{signer_view.get('expires_at')}）"
    else:
        key_detail = f"签名密钥 {key_id} 为 active 且未过期"
    add_check("signer_key", key_ok, key_detail)

    runtime_ok = sys.version_info >= MIN_PYTHON
    add_check(
        "python_runtime",
        runtime_ok,
        f"Python {platform.python_version()}（要求 >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}）",
        f"运行环境 Python {platform.python_version()} 低于 AIBOM 要求的 {MIN_PYTHON[0]}.{MIN_PYTHON[1]}",
    )

    for err in result.get("errors", []):
        text = str(err)
        if trust_error and trust_error in text:
            continue
        if text and text not in errors:
            errors.append(text)

    ok = all(item["ok"] for item in checks) and not errors
    trust_view = {
        "path": _rel(trust_path),
        "loaded": trust is not None,
        "fingerprint": supply_chain.trust_fingerprint(trust) if trust is not None else None,
        "signer_key": signer_view,
        "keys": [_key_view(k) for k in (trust.public_keys() if trust is not None else [])],
    }
    aibom_view = {
        "path": _rel(aibom_path),
        "sha256": _sha256_file(aibom_path),
        "schema": recorded.get("schema") if isinstance(recorded, dict) else None,
        "python_requires": recorded.get("python_requires") if isinstance(recorded, dict) else None,
        "generated_at": recorded.get("generated_at") if isinstance(recorded, dict) else None,
        "alg": recorded.get("alg") if isinstance(recorded, dict) else None,
        "key_id": key_id,
        "signature_ok": signature_ok,
        "components": components,
        "providers_ok": providers_ok,
        "providers": provider_names,
        "dependencies": {
            "policy": dep_policy or "unknown",
            "third_party": third_party,
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }
    return {
        "schema": REPORT_SCHEMA,
        "generated_at": now,
        "ok": ok,
        "python": platform.python_version(),
        "source": {
            "commit": _git_commit(),
            "ref": os.environ.get("GITHUB_REF", ""),
            "run_id": os.environ.get("GITHUB_RUN_ID", ""),
            "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        },
        "aibom": aibom_view,
        "providers": provider_results,
        "trust": trust_view,
        "checks": checks,
        "errors": errors,
    }


def render_summary(report: dict[str, Any]) -> str:
    aibom_view = report["aibom"]
    trust_view = report["trust"]
    status = "通过" if report["ok"] else "失败"
    lines = [
        "# AIBOM 校验报告",
        "",
        f"- 结果：**{status}**",
        f"- 生成时间：{report['generated_at']}",
        f"- 提交：{report['source'].get('commit') or '未知'}",
        f"- AIBOM：`{aibom_view['path']}`（schema `{aibom_view.get('schema')}`，sha256 `{aibom_view.get('sha256')}`）",
        f"- 签名：{aibom_view.get('alg') or 'Ed25519'}，key_id `{aibom_view.get('key_id')}`",
        f"- 组件数：{aibom_view.get('components')}",
        f"- 依赖策略：{aibom_view['dependencies'].get('policy')}（第三方依赖 {len(aibom_view['dependencies'].get('third_party') or [])} 个）",
        f"- provider：{', '.join(aibom_view.get('providers') or []) or '无'}",
        f"- 信任根：`{trust_view.get('path')}`（loaded={trust_view.get('loaded')}）",
        "",
        "| 检查项 | 结果 | 说明 |",
        "|---|---|---|",
    ]
    for check in report["checks"]:
        detail = str(check["detail"]).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{check['id']}` | {'PASS' if check['ok'] else 'FAIL'} | {detail} |")
    if report["errors"]:
        lines.extend(["", "## 失败原因", ""])
        lines.extend(f"- {err}" for err in report["errors"])
    lines.append("")
    return "\n".join(lines)


def _annotation(message: str) -> str:
    text = str(message).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return f"::error title=AIBOM 校验失败::{text}"


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AIBOM CI/流水线门禁")
    parser.add_argument("--package-dir", default=str(ROOT / PACKAGE_NAME))
    parser.add_argument("--aibom", default=None)
    parser.add_argument("--provider-lock", default=None)
    parser.add_argument("--trust", default=None)
    parser.add_argument("--report", default=None)
    parser.add_argument("--summary-out", default=None)
    parser.add_argument("--attestation", default=None)
    parser.add_argument("--annotations", action="store_true")
    parser.add_argument("--quiet", action="store_true", help="不向 stdout 输出完整 JSON 报告（报告仍可经 --report 落盘）")
    args = parser.parse_args(argv)

    package_dir = Path(args.package_dir)
    aibom_path = Path(args.aibom) if args.aibom else package_dir / aibom.AIBOM_PATH.name
    provider_lock_path = Path(args.provider_lock) if args.provider_lock else package_dir / provider_lock.LOCK_PATH.name

    report = build_report(
        package_dir=package_dir,
        aibom_path=aibom_path,
        provider_lock_path=provider_lock_path,
        trust_arg=args.trust,
    )

    report_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    summary = render_summary(report)
    if args.report:
        _write_text(Path(args.report), report_text)
    if args.summary_out:
        _write_text(Path(args.summary_out), summary)
    if args.attestation:
        attestation = {
            "schema": ATTESTATION_SCHEMA,
            "generated_at": report["generated_at"],
            "verified": report["ok"],
            "source": report["source"],
            "aibom": {
                "path": report["aibom"]["path"],
                "sha256": report["aibom"]["sha256"],
                "schema": report["aibom"]["schema"],
                "alg": report["aibom"]["alg"],
                "key_id": report["aibom"]["key_id"],
                "signature_ok": report["aibom"]["signature_ok"],
                "components": report["aibom"]["components"],
            },
            "trust": {
                "path": report["trust"]["path"],
                "fingerprint": report["trust"]["fingerprint"],
                "signer_key": report["trust"]["signer_key"],
            },
            "report_sha256": _canonical_digest(report),
        }
        _write_text(Path(args.attestation), json.dumps(attestation, ensure_ascii=False, indent=2) + "\n")

    if not args.quiet:
        sys.stdout.write(report_text)
    if args.annotations or os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        for err in report["errors"] or ([] if report["ok"] else ["AIBOM 校验未通过"]):
            sys.stdout.write(_annotation(err) + "\n")
    if args.attestation and report["ok"]:
        sys.stdout.write(f"AIBOM 校验证明已生成: {args.attestation}\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
