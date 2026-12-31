"""供应链签名的密钥后端与信任根（非对称签名，支持 KMS/HSM 桥接）。

- provider 锁定文件与 AIBOM 统一用 Ed25519 签名（复用 ``menshen.signing``，纯标准库实现）；
  不再保留任何默认 HMAC 占位密钥。
- 验签方只需可信公钥集（默认 ``menshen/supply_chain_trust.json``，可用 ``--trust`` 或环境变量
  ``MENSHEN_SUPPLY_CHAIN_TRUST`` 指向受保护位置的只读副本；生产建议由 CI/运维侧注入）。
- 签发私钥不进入代码库，支持三种后端（优先级从高到低）：
  1. 显式私钥文件（``--key`` 或 ``MENSHEN_SUPPLY_CHAIN_KEY`` 指向文件；POSIX 下要求 0600）；
  2. ``MENSHEN_SUPPLY_CHAIN_KEY`` 为 64 位十六进制种子（仅 CI 临时密钥/开发用）；
  3. 外部 KMS/HSM 签名命令：``MENSHEN_SUPPLY_CHAIN_SIGN_CMD`` + ``MENSHEN_SUPPLY_CHAIN_KEY_ID``
     + ``MENSHEN_SUPPLY_CHAIN_PUBLIC_KEY``。命令以 stdin 接收规范化 JSON 载荷（UTF-8），
     以 stdout 返回 ``{"signature": "<128 位十六进制>"}``；不经过 shell，超时 15 秒，
     返回码非 0、超时、输出超长/格式非法或签名自校验失败一律 fail closed。
- 信任根变更（新增/轮换密钥）需显式 ``--rotate-trust``，并作为独立评审项提交。
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
from pathlib import Path
from typing import Any, Protocol

from .signing import (
    ALG,
    KeyStore,
    SignatureError,
    canonical_json,
    generate_keypair,
    load_private_key,
    public_of,
    sign_payload,
    verify_payload,
)

TRUST_PATH = Path(__file__).with_name("supply_chain_trust.json")
TRUST_SCHEMA = "menshen.supply_chain_trust/v1"
ENV_KEY = "MENSHEN_SUPPLY_CHAIN_KEY"
ENV_TRUST = "MENSHEN_SUPPLY_CHAIN_TRUST"
ENV_SIGN_CMD = "MENSHEN_SUPPLY_CHAIN_SIGN_CMD"
ENV_KEY_ID = "MENSHEN_SUPPLY_CHAIN_KEY_ID"
ENV_PUBLIC_KEY = "MENSHEN_SUPPLY_CHAIN_PUBLIC_KEY"
ENV_SIGN_TIMEOUT = "MENSHEN_SUPPLY_CHAIN_SIGN_TIMEOUT"
DEFAULT_SIGN_TIMEOUT = 15.0
MAX_SIGN_RESPONSE_BYTES = 4096


class SupplyChainError(RuntimeError):
    """供应链签名/信任根配置错误（fail closed）。"""


class Signer(Protocol):
    alg: str
    key_id: str
    public_key: str

    def sign(self, payload: Any) -> str:
        ...


def _key_id_of(public_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()[:16]


def _validate_public(public_hex: str) -> str:
    if not isinstance(public_hex, str):
        raise SupplyChainError("公钥必须为十六进制字符串")
    try:
        raw = bytes.fromhex(public_hex)
    except ValueError as exc:
        raise SupplyChainError("公钥编码非法") from exc
    if len(raw) != 32:
        raise SupplyChainError("Ed25519 公钥必须为 32 字节")
    return public_hex


class LocalSigner:
    """本地 Ed25519 私钥签名器（私钥文件应 0600 保存，生产建议放 KMS/HSM）。"""

    alg = ALG

    def __init__(self, private_key: dict[str, Any]):
        if not isinstance(private_key, dict) or private_key.get("alg") != ALG:
            raise SupplyChainError("私钥格式非法或算法不受支持")
        try:
            public = public_of(private_key)
        except SignatureError as exc:
            raise SupplyChainError(str(exc)) from exc
        self._private = private_key
        self.public_key = str(public["public_key"])
        self.key_id = str(public["key_id"])

    @classmethod
    def from_file(cls, path: str | Path) -> "LocalSigner":
        target = Path(path)
        if not target.is_file():
            raise SupplyChainError(f"供应链签名私钥文件不存在: {target}")
        if os.name == "posix":
            try:
                mode = target.stat().st_mode & 0o777
            except OSError as exc:
                raise SupplyChainError("供应链签名私钥文件不可读") from exc
            if mode & 0o077:
                raise SupplyChainError("供应链签名私钥文件权限过宽（要求 0600）")
        try:
            key = load_private_key(target)
        except (OSError, json.JSONDecodeError, SignatureError, ValueError) as exc:
            raise SupplyChainError(f"供应链签名私钥不可读或格式非法: {type(exc).__name__}") from exc
        return cls(key)

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "LocalSigner":
        try:
            seed = bytes.fromhex(seed_hex.strip())
        except ValueError as exc:
            raise SupplyChainError("环境变量 MENSHEN_SUPPLY_CHAIN_KEY 必须为 64 位十六进制种子或私钥文件路径") from exc
        if len(seed) != 32:
            raise SupplyChainError("环境变量 MENSHEN_SUPPLY_CHAIN_KEY 种子必须为 32 字节")
        return cls(generate_keypair(seed=seed))

    def sign(self, payload: Any) -> str:
        try:
            return sign_payload(self._private, payload)
        except SignatureError as exc:
            raise SupplyChainError(f"供应链载荷签名失败: {exc}") from exc


def _parse_command(raw: str) -> list[str]:
    text = (raw or "").strip()
    if not text:
        raise SupplyChainError("MENSHEN_SUPPLY_CHAIN_SIGN_CMD 为空")
    if text.startswith("["):
        try:
            command = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SupplyChainError("MENSHEN_SUPPLY_CHAIN_SIGN_CMD JSON 数组格式非法") from exc
    else:
        command = shlex.split(text, posix=os.name != "nt")
    if not isinstance(command, list) or not command or not all(isinstance(part, str) and part for part in command):
        raise SupplyChainError("MENSHEN_SUPPLY_CHAIN_SIGN_CMD 命令格式非法")
    return command


class KmsBridgeSigner:
    """外部 KMS/HSM 桥接签名器：私钥永不进入本进程，只接收签名结果并自校验。"""

    alg = ALG

    def __init__(
        self,
        command: list[str],
        *,
        key_id: str,
        public_key: str,
        timeout: float = DEFAULT_SIGN_TIMEOUT,
    ):
        if not isinstance(command, list) or not command or not all(isinstance(c, str) and c.strip() for c in command):
            raise SupplyChainError("KMS 签名命令必须为非空参数数组")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not (0 < float(timeout) <= 60.0):
            raise SupplyChainError("KMS 签名超时须在 (0, 60] 秒内")
        self._command = list(command)
        self._timeout = float(timeout)
        self.public_key = _validate_public(public_key)
        expected_id = _key_id_of(self.public_key)
        if not key_id:
            raise SupplyChainError("KMS 签名器须提供 key_id（MENSHEN_SUPPLY_CHAIN_KEY_ID）")
        if key_id != expected_id:
            raise SupplyChainError("KMS 签名器 key_id 与公钥不匹配")
        self.key_id = key_id

    def sign(self, payload: Any) -> str:
        body = canonical_json(payload)
        try:
            proc = subprocess.run(
                self._command,
                input=body,
                capture_output=True,
                timeout=self._timeout,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SupplyChainError("KMS/HSM 签名命令超时") from exc
        except OSError as exc:
            raise SupplyChainError(f"KMS/HSM 签名命令无法执行: {type(exc).__name__}") from exc
        if proc.returncode != 0:
            raise SupplyChainError(f"KMS/HSM 签名命令返回非零退出码: {proc.returncode}")
        raw = proc.stdout or b""
        if len(raw) > MAX_SIGN_RESPONSE_BYTES:
            raise SupplyChainError("KMS/HSM 签名响应过长")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SupplyChainError("KMS/HSM 签名响应不是合法 JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("signature"), str):
            raise SupplyChainError("KMS/HSM 签名响应缺少 signature 字段")
        signature = data["signature"].strip()
        if len(signature) != 128:
            raise SupplyChainError("KMS/HSM 返回的 Ed25519 签名长度非法")
        if not verify_payload(self.public_key, payload, signature):
            raise SupplyChainError("KMS/HSM 返回的签名未通过公钥自校验")
        return signature


def load_signer(key_path: str | Path | None = None) -> Signer:
    """按优先级加载签发器：显式路径 → 环境变量种子/路径 → KMS 桥接命令；都没有即拒绝。"""
    if key_path is not None:
        return LocalSigner.from_file(key_path)
    key_env = os.environ.get(ENV_KEY, "").strip()
    if key_env:
        candidate = Path(key_env)
        if candidate.is_file():
            return LocalSigner.from_file(candidate)
        return LocalSigner.from_seed_hex(key_env)
    sign_cmd = os.environ.get(ENV_SIGN_CMD, "").strip()
    if sign_cmd:
        timeout_raw = os.environ.get(ENV_SIGN_TIMEOUT, "").strip()
        try:
            timeout = float(timeout_raw) if timeout_raw else DEFAULT_SIGN_TIMEOUT
        except ValueError as exc:
            raise SupplyChainError("MENSHEN_SUPPLY_CHAIN_SIGN_TIMEOUT 必须为数字") from exc
        return KmsBridgeSigner(
            _parse_command(sign_cmd),
            key_id=os.environ.get(ENV_KEY_ID, "").strip(),
            public_key=os.environ.get(ENV_PUBLIC_KEY, "").strip(),
            timeout=timeout,
        )
    raise SupplyChainError(
        "未配置供应链签名密钥：请通过 --key 指定私钥文件、设置 MENSHEN_SUPPLY_CHAIN_KEY（私钥文件路径或 64 位十六进制种子），"
        "或配置 KMS/HSM 桥接命令 MENSHEN_SUPPLY_CHAIN_SIGN_CMD + MENSHEN_SUPPLY_CHAIN_KEY_ID + MENSHEN_SUPPLY_CHAIN_PUBLIC_KEY"
    )


def resolve_trust_path(path: str | Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    env_path = os.environ.get(ENV_TRUST, "").strip()
    return Path(env_path) if env_path else TRUST_PATH


def load_trust(path: str | Path | None = None) -> KeyStore:
    """加载可信公钥集；文件缺失或格式非法一律抛 SupplyChainError（fail closed）。"""
    target = resolve_trust_path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise SupplyChainError(f"供应链可信公钥集不可读: {target}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SupplyChainError("供应链可信公钥集不是合法 JSON") from exc
    if not isinstance(data, dict) or data.get("schema") != TRUST_SCHEMA or data.get("alg") != ALG:
        raise SupplyChainError("供应链可信公钥集格式不受支持")
    keys = data.get("keys")
    if not isinstance(keys, list) or not keys:
        raise SupplyChainError("供应链可信公钥集缺少 keys")
    store = KeyStore()
    try:
        for entry in keys:
            if not isinstance(entry, dict):
                raise SignatureError("可信公钥条目格式非法")
            store.add(
                entry,
                status=entry.get("status", "active"),
                issuer=entry.get("issuer", ""),
                expires_at=entry.get("expires_at", ""),
            )
    except SignatureError as exc:
        raise SupplyChainError(f"供应链可信公钥集条目非法: {exc}") from exc
    return store


def save_trust(store: KeyStore, path: str | Path | None = None) -> Path:
    target = resolve_trust_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": TRUST_SCHEMA,
        "alg": ALG,
        "keys": store.public_keys(),
    }
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return target


def ensure_trust(
    signer: Signer,
    *,
    path: str | Path | None = None,
    rotate: bool = False,
    issuer: str = "menshen-supply-chain",
) -> KeyStore:
    """确保签名公钥在可信集内：首次初始化自动登记，普通 pin 不允许悄悄换钥。"""
    target = resolve_trust_path(path)
    if target.exists():
        store = load_trust(target)
        entry = store.get(signer.key_id)
        if entry is not None:
            if entry.get("public_key") != signer.public_key:
                raise SupplyChainError("可信公钥集中 key_id 对应的公钥与签名器不一致")
            if entry.get("status") != "active":
                if not rotate:
                    raise SupplyChainError("签名密钥已在可信公钥集中被吊销；如需重新启用请显式 --rotate-trust 并评审")
                store.add({"alg": ALG, "key_id": signer.key_id, "public_key": signer.public_key}, status="active", issuer=issuer)
                save_trust(store, target)
            return store
        if not rotate:
            raise SupplyChainError(
                "签名密钥不在可信公钥集内；更换/新增签名密钥须显式 --rotate-trust 并作为独立评审项"
            )
    else:
        store = KeyStore()
    store.add(
        {"alg": ALG, "key_id": signer.key_id, "public_key": signer.public_key},
        status="active",
        issuer=issuer,
    )
    save_trust(store, target)
    return store


def trust_fingerprint(store: KeyStore) -> dict[str, Any]:
    keys = store.public_keys()
    return {
        "keys": len(keys),
        "key_ids": [k["key_id"] for k in keys],
        "active": [k["key_id"] for k in keys if k.get("status") == "active"],
    }
