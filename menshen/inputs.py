"""送审材料 schema 校验（整改 R-MS-05）。

入口与主控在取证前都调用 validate_submission；校验失败的送审单进入明确失败终态
（Status.FAILED + VALIDATION_ERROR 事件），不再抛未捕获异常、不再卡在中间状态。
校验信息只描述字段路径与规则，不回显原始字段值，避免把敏感值写进台账。
"""
from __future__ import annotations

import json
from typing import Any

from .models import Gate, Submission

MAX_ID_CHARS = 200
MAX_SAMPLES = 100
MAX_DOCS = 50
MAX_DOC_CHARS = 200_000
MAX_METADATA_CHARS = 20_000

_BOOL_FIELDS = (
    "minors_involved",
    "guardian_consent",
    "separate_consent",
    "copyright_protected",
    "cross_border",
    "eval_passed",
    "has_public_opinion",
    "security_assessment_passed",
    "labeling_explicit",
    "labeling_implicit",
    "shares_with_third_party",
    "third_party_consent",
    "automated_decision",
    "opt_out_available",
)
_STR_FIELDS = (
    "license",
    "lawful_basis",
    "license_valid_until",
    "eval_date",
    "transfer_mechanism",
    "region",
    "algorithm_filing_id",
)


class SubmissionError(ValueError):
    """送审材料不符合输入 schema。"""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_submission(gate: Any, submission: Any) -> list[str]:
    """返回问题列表（字段路径 + 规则），空列表表示合法。"""
    problems: list[str] = []
    if not isinstance(gate, Gate):
        problems.append("gate 必须为 Gate 枚举")
    if not isinstance(submission, Submission):
        return problems + ["送审材料必须为 Submission 对象"]

    for name in ("subject_id", "subject_name", "submitted_by"):
        value = getattr(submission, name)
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{name} 必须为非空字符串")
        elif len(value) > MAX_ID_CHARS:
            problems.append(f"{name} 超过长度上限 {MAX_ID_CHARS}")

    samples = submission.samples
    if not isinstance(samples, (tuple, list)):
        problems.append("samples 必须为字符串数组")
    else:
        if len(samples) > MAX_SAMPLES:
            problems.append(f"samples 数量超过上限 {MAX_SAMPLES}")
        for idx, item in enumerate(samples):
            if not isinstance(item, str):
                problems.append(f"samples[{idx}] 必须为字符串")

    documents = submission.documents
    if not isinstance(documents, dict):
        problems.append("documents 必须为字符串映射")
    else:
        if len(documents) > MAX_DOCS:
            problems.append(f"documents 数量超过上限 {MAX_DOCS}")
        for key, value in documents.items():
            if not isinstance(key, str) or not key.strip():
                problems.append("documents 的键必须为非空字符串")
            elif len(key) > MAX_ID_CHARS:
                problems.append(f"documents 的键超过长度上限 {MAX_ID_CHARS}")
            if not isinstance(value, str):
                problems.append("documents 的值必须为字符串")
            elif len(value) > MAX_DOC_CHARS:
                problems.append(f"documents 的值超过长度上限 {MAX_DOC_CHARS}")

    metadata = submission.metadata
    if not isinstance(metadata, dict):
        problems.append("metadata 必须为对象")
        return problems
    try:
        serialized = json.dumps(metadata, ensure_ascii=False)
    except (TypeError, ValueError):
        problems.append("metadata 必须为可 JSON 序列化对象")
        return problems
    if len(serialized) > MAX_METADATA_CHARS:
        problems.append(f"metadata 序列化后超过长度上限 {MAX_METADATA_CHARS}")
    for key in metadata:
        if not isinstance(key, str):
            problems.append("metadata 的键必须为字符串")

    if "modalities" in metadata:
        modalities = metadata["modalities"]
        if not isinstance(modalities, list) or not all(isinstance(m, str) for m in modalities):
            problems.append("metadata.modalities 必须为字符串数组")
        elif len(modalities) > 20:
            problems.append("metadata.modalities 数量超过上限 20")

    for key in _BOOL_FIELDS:
        if key in metadata and metadata[key] is not None and not isinstance(metadata[key], bool):
            problems.append(f"metadata.{key} 必须为布尔值")
    for key in _STR_FIELDS:
        if key in metadata and metadata[key] is not None and not isinstance(metadata[key], str):
            problems.append(f"metadata.{key} 必须为字符串")
    if "log_retention_days" in metadata:
        days = metadata["log_retention_days"]
        if days is not None and (not isinstance(days, int) or isinstance(days, bool) or days < 0):
            problems.append("metadata.log_retention_days 必须为非负整数")
    if "safety_eval_score" in metadata:
        score = metadata["safety_eval_score"]
        if score is not None and not _is_number(score):
            problems.append("metadata.safety_eval_score 必须为数值")
        elif _is_number(score) and not (0 <= float(score) <= 1):
            problems.append("metadata.safety_eval_score 必须在 0 到 1 之间")
    return problems


def validate_submission_strict(gate: Any, submission: Any) -> None:
    problems = validate_submission(gate, submission)
    if problems:
        raise SubmissionError("；".join(problems))
