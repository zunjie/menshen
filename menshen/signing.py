"""非对称签名与可信公钥集（纯标准库 Ed25519，对齐 RFC 8032）。

整改（遗留边界收敛）：审批身份断言不再使用本地 HMAC 对称密钥模拟 SSO，
改为「签发方持私钥签名、门神只持公钥验签」：
- 签发（ApprovalAuthority.issue，模拟 SSO + 工单系统）使用私钥签名字段规范化 JSON；
- 验签（PublicKeyVerifier / KeyStore）只依赖可信公钥集（trusted_keys.json），
  公钥按 key_id 索引并带启用/吊销状态，未知、吊销或算法不符的 key_id 一律拒绝；
- 私钥仅由签发方持有，落盘文件权限 0600，并建议生产交由 KMS/HSM 托管。

签名算法为 Ed25519（RFC 8032）：密钥生成约 1 ms、签名/验签约 3 ms，
便于单测与演示反复执行；实现已用 RFC 8032 §7.1 测试向量校验（见 tests/test_hardening.py）。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ALG = "Ed25519"
KEY_SCHEMA = "menshen.signing_key/v1"
STORE_SCHEMA = "menshen.trusted_keys/v1"

# ---------- Ed25519（RFC 8032）----------


class SignatureError(RuntimeError):
    """签名或公钥校验失败。"""


_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = 4 * _inv(5) % _Q
_BX = _xrecover(_BY)
_BASE = (_BX % _Q, _BY, 1, (_BX * _BY) % _Q)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    a = (p[1] - p[0]) * (q[1] - q[0]) % _Q
    b = (p[1] + p[0]) * (q[1] + q[0]) % _Q
    c = 2 * p[3] * q[3] * _D % _Q
    d = 2 * p[2] * q[2] % _Q
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _scalar_mult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    return result


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    zinv = _inv(point[2])
    x = point[0] * zinv % _Q
    y = point[1] * zinv % _Q
    data = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        data[31] |= 0x80
    return bytes(data)


def _is_on_curve(point: tuple[int, int, int, int]) -> bool:
    x, y, z, t = point
    return (-x * x + y * y - z * z - _D * (t * t)) % _Q == 0 and (x * y) % _Q == t * z % _Q


def _decode_point(data: bytes) -> tuple[int, int, int, int]:
    if len(data) != 32:
        raise SignatureError("公钥/签名点长度非法")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _Q:
        raise SignatureError("公钥/签名点编码非规范")
    x = _xrecover(y)
    if (x & 1) != (data[31] >> 7):
        x = _Q - x
    point = (x, y, 1, x * y % _Q)
    if not _is_on_curve(point):
        raise SignatureError("公钥/签名点不在曲线上")
    return point


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def public_key_bytes(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise SignatureError("Ed25519 私钥种子必须为 32 字节")
    digest = _sha512(seed)
    scalar = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return _encode_point(_scalar_mult(_BASE, scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    digest = _sha512(seed)
    scalar = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    public = _encode_point(_scalar_mult(_BASE, scalar))
    nonce = int.from_bytes(_sha512(digest[32:] + message), "little") % _L
    r_bytes = _encode_point(_scalar_mult(_BASE, nonce))
    challenge = int.from_bytes(_sha512(r_bytes + public + message), "little") % _L
    s = (nonce + challenge * scalar) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        a_point = _decode_point(public)
        r_point = _decode_point(signature[:32])
    except SignatureError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    challenge = int.from_bytes(_sha512(signature[:32] + public + message), "little") % _L
    left = _scalar_mult(_BASE, s)
    right = _point_add(r_point, _scalar_mult(a_point, challenge))
    zinv = _inv(left[2] * right[2] % _Q)
    return (left[0] * right[2] - right[0] * left[2]) % _Q == 0 and (left[1] * right[2] - right[1] * left[2]) % _Q == 0


# ---------- 密钥与规范化载荷 ----------


def canonical_json(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _key_id(public_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()[:16]


def generate_keypair(seed: bytes | None = None) -> dict[str, Any]:
    """生成 Ed25519 密钥对；返回私钥字典（含 seed，仅签发方持有）。"""
    raw = bytes(seed) if seed is not None else secrets.token_bytes(32)
    public_hex = public_key_bytes(raw).hex()
    return {
        "schema": KEY_SCHEMA,
        "alg": ALG,
        "key_id": _key_id(public_hex),
        "public_key": public_hex,
        "seed": raw.hex(),
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }


def public_of(private_key: dict[str, Any]) -> dict[str, Any]:
    """从私钥字典导出公钥条目（不含 seed）。"""
    public_hex = str(private_key.get("public_key", ""))
    if len(public_hex) != 64:
        raise SignatureError("私钥缺少公钥字段")
    return {"alg": ALG, "key_id": private_key.get("key_id") or _key_id(public_hex), "public_key": public_hex}


def _seed_of(private_key: Any) -> bytes:
    if not isinstance(private_key, dict) or private_key.get("alg") != ALG:
        raise SignatureError("私钥格式非法或算法不受支持")
    try:
        seed = bytes.fromhex(str(private_key.get("seed", "")))
    except ValueError as exc:
        raise SignatureError("私钥种子编码非法") from exc
    if len(seed) != 32:
        raise SignatureError("私钥种子长度非法")
    expected_public = public_key_bytes(seed).hex()
    if private_key.get("public_key") and private_key["public_key"] != expected_public:
        raise SignatureError("私钥与公钥不匹配")
    return seed


def sign_bytes(private_key: dict[str, Any], message: bytes) -> str:
    return ed25519_sign(_seed_of(private_key), message).hex()


def verify_bytes(public_key: dict[str, Any] | str, message: bytes, signature_hex: str) -> bool:
    """验签；任何格式问题一律返回 False（不抛出，避免被异常形态探测）。"""
    try:
        public_hex = public_key if isinstance(public_key, str) else str(public_key.get("public_key", ""))
        if not isinstance(public_key, str) and public_key.get("alg") not in (None, ALG):
            return False
        public = bytes.fromhex(public_hex)
        signature = bytes.fromhex(str(signature_hex))
    except (ValueError, TypeError, AttributeError):
        return False
    return ed25519_verify(public, message, signature)


def sign_payload(private_key: dict[str, Any], payload: Any) -> str:
    return sign_bytes(private_key, canonical_json(payload))


def verify_payload(public_key: dict[str, Any] | str, payload: Any, signature_hex: str) -> bool:
    return verify_bytes(public_key, canonical_json(payload), signature_hex)


class KeyStore:
    """可信公钥集：按 key_id 索引，支持 active/revoked 状态与有效期。"""

    def __init__(self, keys: list[dict[str, Any]] | None = None):
        self._keys: dict[str, dict[str, Any]] = {}
        for entry in keys or []:
            self.add(entry)

    def add(self, key: dict[str, Any], *, status: str = "active", issuer: str = "", expires_at: str = "") -> str:
        if not isinstance(key, dict) or key.get("alg") != ALG:
            raise SignatureError("仅接受 Ed25519 公钥")
        public_hex = str(key.get("public_key", ""))
        try:
            raw = bytes.fromhex(public_hex)
        except ValueError as exc:
            raise SignatureError("公钥编码非法") from exc
        if len(raw) != 32:
            raise SignatureError("公钥长度非法")
        if "seed" in key:
            raise SignatureError("可信公钥集不得包含私钥种子")
        key_id = key.get("key_id") or _key_id(public_hex)
        if key_id != _key_id(public_hex):
            raise SignatureError("公钥 key_id 与公钥不匹配")
        if status not in ("active", "revoked"):
            raise SignatureError("公钥状态只能为 active 或 revoked")
        self._keys[key_id] = {
            "alg": ALG,
            "key_id": key_id,
            "public_key": public_hex,
            "status": status,
            "issuer": issuer,
            "expires_at": expires_at,
        }
        return key_id

    def revoke(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise SignatureError(f"未知公钥: {key_id}")
        self._keys[key_id]["status"] = "revoked"

    def get(self, key_id: str) -> dict[str, Any] | None:
        return self._keys.get(key_id)

    def __len__(self) -> int:
        return len(self._keys)

    def public_keys(self) -> list[dict[str, Any]]:
        return [
            {
                "alg": entry["alg"],
                "key_id": entry["key_id"],
                "public_key": entry["public_key"],
                "status": entry["status"],
                "issuer": entry["issuer"],
                "expires_at": entry["expires_at"],
            }
            for _, entry in sorted(self._keys.items())
        ]

    def verify(self, key_id: str, payload: Any, signature_hex: str, *, at: str | None = None) -> None:
        entry = self._keys.get(str(key_id or ""))
        if entry is None:
            raise SignatureError("未知签名密钥（key_id 不在可信公钥集内）")
        if entry["status"] != "active":
            raise SignatureError("签名密钥已吊销")
        if entry.get("expires_at") and at:
            try:
                from datetime import datetime as _dt

                if _dt.fromisoformat(at) >= _dt.fromisoformat(entry["expires_at"]):
                    raise SignatureError("签名密钥已过期")
            except ValueError as exc:
                raise SignatureError("密钥有效期或校验时间格式非法") from exc
        if not verify_payload(entry, payload, signature_hex):
            raise SignatureError("签名校验失败（签名被伪造或载荷被篡改）")

    def to_dict(self) -> dict[str, Any]:
        return {"schema": STORE_SCHEMA, "alg": ALG, "keys": self.public_keys()}

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        return target

    @classmethod
    def load(cls, path: str | Path) -> "KeyStore":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("schema") != STORE_SCHEMA or data.get("alg") != ALG:
            raise SignatureError("可信公钥集文件格式不受支持")
        keys = data.get("keys")
        if not isinstance(keys, list):
            raise SignatureError("可信公钥集缺少 keys")
        store = cls()
        for entry in keys:
            if not isinstance(entry, dict):
                raise SignatureError("可信公钥条目格式非法")
            store.add(entry, status=entry.get("status", "active"), issuer=entry.get("issuer", ""), expires_at=entry.get("expires_at", ""))
        return store

    @classmethod
    def from_key(cls, key: dict[str, Any]) -> "KeyStore":
        return cls([public_of(key)])


def save_private_key(path: str | Path, key: dict[str, Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(key, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def load_private_key(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    _seed_of(data)
    return data


_DEV_KEYS: dict[str, Any] | None = None


def dev_keypair() -> dict[str, Any]:
    """进程内缓存的演示密钥（仅用于 demo/测试；生产由 SSO/工单系统签发）。"""
    global _DEV_KEYS
    if _DEV_KEYS is None:
        _DEV_KEYS = generate_keypair()
    return _DEV_KEYS


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) >= 3 and args[0] == "keygen" and args[1] == "--out":
        out = Path(args[2])
        key = generate_keypair()
        private_path = save_private_key(out / "issuer_private.json", key)
        public_path = KeyStore.from_key(key).save(out / "trusted_keys.json")
        print(
            json.dumps(
                {
                    "key_id": key["key_id"],
                    "alg": key["alg"],
                    "private_key": str(private_path),
                    "trusted_keys": str(public_path),
                },
                ensure_ascii=False,
            )
        )
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
