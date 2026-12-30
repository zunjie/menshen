"""AIBOM：AI 组件清单与完整性校验（整改 R-MS-11）。

- 记录 `menshen/` 包内全部文件（含 provider_lock.json）的 sha256、字节数与行数；
- 登记 provider 清单摘要（与 provider_lock.json 对齐）；
- 用 AST 扫描全部 import，只允许标准库与包内相对导入，出现第三方依赖即失败；
- 整个清单用 HMAC 签名，防止清单本身被改写；清单文件自身不纳入哈希。

CLI:
    python -m menshen.aibom --generate   # 重建 menshen/aibom.lock.json
    python -m menshen.aibom --verify     # 校验当前代码/依赖/锁定文件与清单一致
"""
from __future__ import annotations

import ast
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from .provider_lock import LOCK_PATH as PROVIDER_LOCK_PATH
from .provider_lock import canonical, sign

AIBOM_SCHEMA = "menshen.aibom/v1"
AIBOM_PATH = Path(__file__).with_name("aibom.lock.json")
_STDLIB = set(getattr(sys, "stdlib_module_names", ()))
_IGNORED_SUFFIXES = (".pyc",)


def _iter_files(package_dir: Path) -> list[Path]:
    files: list[Path] = []
    for p in sorted(package_dir.rglob("*")):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts:
            continue
        if p.name == AIBOM_PATH.name or p.suffix in _IGNORED_SUFFIXES:
            continue
        files.append(p)
    return files


def _hash_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "lines": raw.decode("utf-8", errors="replace").count("\n"),
    }


def scan_imports(package_dir: Path) -> dict[str, Any]:
    """AST 扫描 import：返回所有顶层模块与第三方模块列表。"""
    modules: set[str] = set()
    for p in sorted(package_dir.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # 包内相对导入
                if node.module:
                    modules.add(node.module.split(".")[0])
    third_party = sorted(m for m in modules if m not in _STDLIB and m != "menshen")
    return {"imports": sorted(modules), "third_party": third_party}


def build_aibom(package_dir: str | Path | None = None) -> dict[str, Any]:
    package_dir = Path(package_dir or Path(__file__).parent)
    components = []
    for p in _iter_files(package_dir):
        rel = p.relative_to(package_dir).as_posix()
        components.append({"path": rel, **_hash_file(p)})
    lock_file = package_dir / PROVIDER_LOCK_PATH.name
    providers: dict[str, Any] = {}
    if lock_file.exists():
        lock = json.loads(lock_file.read_text(encoding="utf-8"))
        for name, entry in sorted(lock.get("providers", {}).items()):
            providers[name] = {
                "manifest_digest": entry.get("manifest_digest"),
                "manifest": entry.get("manifest"),
            }
    body = {
        "schema": AIBOM_SCHEMA,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "python_requires": ">=3.11",
        "components": components,
        "dependencies": {"policy": "stdlib-only", **scan_imports(package_dir)},
        "providers": providers,
    }
    body["signature"] = sign(body)
    return body


def generate(package_dir: str | Path | None = None, aibom_path: str | Path | None = None) -> dict[str, Any]:
    package_dir = Path(package_dir or Path(__file__).parent)
    aibom_path = Path(aibom_path or package_dir / AIBOM_PATH.name)
    aibom = build_aibom(package_dir)
    aibom_path.write_text(json.dumps(aibom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return aibom


def verify(package_dir: str | Path | None = None, aibom_path: str | Path | None = None) -> dict[str, Any]:
    package_dir = Path(package_dir or Path(__file__).parent)
    aibom_path = Path(aibom_path or package_dir / AIBOM_PATH.name)
    errors: list[str] = []
    try:
        recorded = json.loads(aibom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "errors": [f"AIBOM 不可读: {exc}"], "added": [], "removed": [], "changed": [], "third_party": []}
    if recorded.get("schema") != AIBOM_SCHEMA:
        errors.append("AIBOM schema 不受支持")
    unsigned = {k: v for k, v in recorded.items() if k != "signature"}
    signature_ok = str(recorded.get("signature", "")) == sign(unsigned)
    if not signature_ok:
        errors.append("AIBOM 签名校验失败（疑似被篡改）")

    current = build_aibom(package_dir)
    old_map = {c["path"]: c["sha256"] for c in recorded.get("components", [])}
    new_map = {c["path"]: c["sha256"] for c in current["components"]}
    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    changed = sorted(p for p in set(old_map) & set(new_map) if old_map[p] != new_map[p])
    if added:
        errors.append(f"新增未登记文件: {added}")
    if removed:
        errors.append(f"清单内文件缺失: {removed}")
    if changed:
        errors.append(f"文件内容变化: {changed}")

    third_party = current["dependencies"]["third_party"]
    if third_party:
        errors.append(f"出现未登记的第三方依赖: {third_party}")

    providers_ok = recorded.get("providers") == current.get("providers")
    if not providers_ok:
        errors.append("provider 清单与锁定文件不一致")

    return {
        "ok": signature_ok and not added and not removed and not changed and not third_party and providers_ok,
        "signature_ok": signature_ok,
        "components": len(new_map),
        "providers_ok": providers_ok,
        "added": added,
        "removed": removed,
        "changed": changed,
        "third_party": third_party,
        "errors": errors,
    }


def main() -> int:
    args = sys.argv[1:]
    if args == ["--generate"]:
        aibom = generate()
        print(json.dumps({"generated": AIBOM_PATH.name, "components": len(aibom["components"]), "providers": sorted(aibom["providers"])}, ensure_ascii=False))
        return 0
    if args == ["--verify"]:
        result = verify()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
