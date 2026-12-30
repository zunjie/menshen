"""敏感信息识别与脱敏（落库前统一清洗）。

整改 R-MS-02：送入台账/快照的任何字符串在写入前都要过 redact_text，
保证原始证件号、电话、银行卡、邮箱、密钥凭据不落库、不进报告。
"""
from __future__ import annotations

import re
from typing import Any

ID_CARD_RE = re.compile(
    r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"
)
PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
BANK_CARD_RE = re.compile(r"(?<!\d)(?:62\d{14,17}|4\d{15}|5[1-5]\d{14})(?!\d)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|passwd|密码)\s*[:=]\s*\S{6,})",
    re.IGNORECASE,
)

# 顺序：先长后短，避免被截断成别类命中
_REDACTORS: tuple[tuple[re.Pattern[str], str], ...] = (
    (SECRET_RE, "[REDACTED:SECRET]"),
    (ID_CARD_RE, "[REDACTED:ID_NUMBER]"),
    (BANK_CARD_RE, "[REDACTED:BANK_CARD]"),
    (PHONE_RE, "[REDACTED:PHONE]"),
    (EMAIL_RE, "[REDACTED:EMAIL]"),
)


def mask(value: str) -> str:
    """保留首尾少量字符的掩码形式，用于规则说明与展示。"""
    if len(value) <= 6:
        return "*" * len(value)
    keep = max(2, len(value) // 5)
    return value[:keep] + "*" * (len(value) - keep * 2) + value[-keep:]


def redact_text(text: str) -> str:
    out = text
    for pattern, token in _REDACTORS:
        out = pattern.sub(token, out)
    return out


def sanitize(obj: Any) -> Any:
    """递归清洗任意可 JSON 序列化对象中的字符串值；不改变结构。"""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: sanitize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitize(v) for v in obj]
    return obj
