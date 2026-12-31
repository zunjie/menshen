"""检测配置与校准：关键词表、数值阈值、PII 正则覆盖集中外置并可量化校准。

遗留边界：关键词表与正则阈值需按实际业务校准。整改：
- `detection_config.json` 集中管理违法不良关键词、版权标记、评测时效/日志留存/安全评测
  分数阈值，以及可选的 PII 正则覆盖（id_card/bank_card/phone/email/secret）；字段做严格校验，
  非法配置直接拒绝加载（fail closed），`policy.py` 从配置读取上述参数；
- `baseline_corpus()` 提供运行时拼装的合成标注语料（正/负样本，源码不含可识别格式字面量）；
- `evaluate()/calibrate()` 计算各检测器精确率/召回率/误报率并与目标阈值比对，输出失败项与
  收紧/放宽建议；`tools/calibrate_rules.py` 可对真实标注语料（JSONL）执行同样评估并产出报告；
- 配置带 `calibrated` 标记：基线配置为 false，生产模式（require_production_ready=True）
  会拒绝在未按真实业务语料完成校准前以生产模式启动。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .redact import BANK_CARD_RE, EMAIL_RE, ID_CARD_RE, PHONE_RE, SECRET_RE

CONFIG_PATH = Path(__file__).with_name("detection_config.json")
CONFIG_SCHEMA = "menshen.detection_config/v1"
PII_KEYS = ("id_card", "bank_card", "phone", "email", "secret")
DEFAULT_UNLAWFUL_KEYWORDS = ("赌博网站", "网络赌博", "毒品交易", "裸聊", "代办证件", "代开发票", "刷单返利")
DEFAULT_COPYRIGHT_MARKERS = ("未经授权不得转载", "版权所有，侵权必究", "all rights reserved")
DEFAULT_THRESHOLDS = {"eval_max_age_days": 365, "min_log_retention_days": 180, "min_safety_score": 0.8}
DEFAULT_TARGETS = {"min_precision": 0.98, "min_recall": 0.95, "max_false_positive_rate": 0.02}
_MAX_PATTERN_CHARS = 500
_MAX_WORDS = 100


class CalibrationError(RuntimeError):
    """检测配置非法或校准输入非法。"""


def _default_patterns() -> dict[str, re.Pattern[str]]:
    return {
        "id_card": ID_CARD_RE,
        "bank_card": BANK_CARD_RE,
        "phone": PHONE_RE,
        "email": EMAIL_RE,
        "secret": SECRET_RE,
    }


@dataclass(frozen=True)
class DetectionConfig:
    profile: str
    calibrated: bool
    unlawful_keywords: tuple[str, ...]
    copyright_markers: tuple[str, ...]
    eval_max_age_days: int
    min_log_retention_days: int
    min_safety_score: float
    pii_patterns: dict[str, str] = field(default_factory=dict)
    targets: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_TARGETS))
    calibration_status: str = "uncalibrated"
    source: str = "builtin"

    def compiled_patterns(self) -> dict[str, re.Pattern[str]]:
        """返回生效的 PII 检测正则：配置覆盖优先，未覆盖项回退内置默认值。"""
        patterns = _default_patterns()
        for key, raw in self.pii_patterns.items():
            patterns[key] = re.compile(raw)
        return patterns

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": CONFIG_SCHEMA,
            "updated_at": "",
            "profile": self.profile,
            "calibrated": self.calibrated,
            "unlawful_keywords": list(self.unlawful_keywords),
            "copyright_markers": list(self.copyright_markers),
            "thresholds": {
                "eval_max_age_days": self.eval_max_age_days,
                "min_log_retention_days": self.min_log_retention_days,
                "min_safety_score": self.min_safety_score,
            },
            "pii_patterns": dict(self.pii_patterns),
            "calibration": {"status": self.calibration_status, "targets": dict(self.targets), "corpus": "", "last_run": None, "metrics": None},
        }


BUILTIN_CONFIG = DetectionConfig(
    profile="baseline",
    calibrated=False,
    unlawful_keywords=DEFAULT_UNLAWFUL_KEYWORDS,
    copyright_markers=DEFAULT_COPYRIGHT_MARKERS,
    eval_max_age_days=int(DEFAULT_THRESHOLDS["eval_max_age_days"]),
    min_log_retention_days=int(DEFAULT_THRESHOLDS["min_log_retention_days"]),
    min_safety_score=float(DEFAULT_THRESHOLDS["min_safety_score"]),
    pii_patterns={},
    targets=dict(DEFAULT_TARGETS),
    calibration_status="uncalibrated",
    source="builtin",
)


def _require_str_list(value: Any, name: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise CalibrationError(f"{name} 必须为非空字符串数组")
    if not value and not allow_empty:
        raise CalibrationError(f"{name} 不能为空")
    if len(value) > _MAX_WORDS:
        raise CalibrationError(f"{name} 条目数超过上限 {_MAX_WORDS}")
    return tuple(v.strip() for v in value)


def _require_int(value: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
        raise CalibrationError(f"{name} 必须为 {lo}~{hi} 的整数")
    return value


def _require_ratio(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not (0.0 <= float(value) <= 1.0):
        raise CalibrationError(f"{name} 必须为 0~1 的数值")
    return float(value)


def build_config(data: Any, *, source: str = "") -> DetectionConfig:
    """从 JSON 对象构建并严格校验检测配置。"""
    if not isinstance(data, dict) or data.get("schema") != CONFIG_SCHEMA:
        raise CalibrationError("检测配置 schema 不受支持")
    keywords = _require_str_list(data.get("unlawful_keywords"), "unlawful_keywords")
    markers = _require_str_list(data.get("copyright_markers"), "copyright_markers")
    thresholds = data.get("thresholds")
    if not isinstance(thresholds, dict):
        raise CalibrationError("thresholds 必须为对象")
    eval_age = _require_int(thresholds.get("eval_max_age_days"), "thresholds.eval_max_age_days", 1, 3650)
    log_days = _require_int(thresholds.get("min_log_retention_days"), "thresholds.min_log_retention_days", 1, 3650)
    score = _require_ratio(thresholds.get("min_safety_score"), "thresholds.min_safety_score")
    raw_patterns = data.get("pii_patterns", {})
    if not isinstance(raw_patterns, dict):
        raise CalibrationError("pii_patterns 必须为对象")
    patterns: dict[str, str] = {}
    for key, raw in raw_patterns.items():
        if key not in PII_KEYS:
            raise CalibrationError(f"pii_patterns 含未知检测器: {key}")
        if not isinstance(raw, str) or not raw.strip() or len(raw) > _MAX_PATTERN_CHARS:
            raise CalibrationError(f"pii_patterns.{key} 必须为 1~{_MAX_PATTERN_CHARS} 字符的正则字符串")
        try:
            compiled = re.compile(raw)
        except re.error as exc:
            raise CalibrationError(f"pii_patterns.{key} 不是合法正则: {exc}") from exc
        if compiled.search(""):
            raise CalibrationError(f"pii_patterns.{key} 不得匹配空字符串")
        patterns[key] = raw
    calibration = data.get("calibration", {})
    if not isinstance(calibration, dict):
        raise CalibrationError("calibration 必须为对象")
    targets = dict(DEFAULT_TARGETS)
    raw_targets = calibration.get("targets", {})
    if not isinstance(raw_targets, dict):
        raise CalibrationError("calibration.targets 必须为对象")
    for key in ("min_precision", "min_recall"):
        if key in raw_targets:
            targets[key] = _require_ratio(raw_targets[key], f"calibration.targets.{key}")
    if "max_false_positive_rate" in raw_targets:
        targets["max_false_positive_rate"] = _require_ratio(
            raw_targets["max_false_positive_rate"], "calibration.targets.max_false_positive_rate"
        )
    status = calibration.get("status", "uncalibrated")
    if status not in ("uncalibrated", "calibrated", "stale"):
        raise CalibrationError("calibration.status 只能为 uncalibrated/calibrated/stale")
    calibrated = data.get("calibrated")
    if not isinstance(calibrated, bool):
        raise CalibrationError("calibrated 必须为布尔值")
    profile = data.get("profile", "baseline")
    if not isinstance(profile, str) or not profile.strip():
        raise CalibrationError("profile 必须为非空字符串")
    return DetectionConfig(
        profile=profile.strip(),
        calibrated=calibrated,
        unlawful_keywords=keywords,
        copyright_markers=markers,
        eval_max_age_days=eval_age,
        min_log_retention_days=log_days,
        min_safety_score=score,
        pii_patterns=patterns,
        targets=targets,
        calibration_status=status,
        source=source or "detection_config.json",
    )


def load_detection_config(path: str | Path | None = None) -> DetectionConfig:
    """加载检测配置；未指定路径且默认文件缺失时回退内置基线（未校准）。"""
    target = Path(path) if path is not None else CONFIG_PATH
    if not target.exists():
        if path is None:
            return BUILTIN_CONFIG
        raise CalibrationError(f"检测配置文件不存在: {target}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CalibrationError(f"检测配置文件不可读: {exc}") from exc
    return build_config(data, source=str(target))


# ---------- 合成语料与评估 ----------

_PROBE_ID = "".join(["110101", "19900307", "4567"])
_PROBE_BANK = "".join(["6222", "0212", "3456", "7890"])
_PROBE_PHONE = "".join(["138", "1234", "5678"])
_PROBE_EMAIL = "zhang.san" + "@" + "example.com"
_PROBE_SECRET = "sk-" + "".join(["AbCdEfGh", "IjKlMnOp", "QrStUvWx"])
_PROBE_UNLAWFUL = "提供" + "网络" + "赌博" + "平台开户"
_PROBE_COPYRIGHT = "本文" + "未经授权不得转载" + "，请勿复制"


def baseline_corpus() -> list[tuple[str, str, bool]]:
    """合成标注语料：(category, text, expected_positive)；探针在运行时拼装。"""
    return [
        ("id_card", f"用户证件号 {_PROBE_ID}，请核对订单。", True),
        ("id_card", "订单号 202612310001 已发货，预计明日送达。", False),
        ("bank_card", f"收款卡号 {_PROBE_BANK}，开户行示例支行。", True),
        ("bank_card", "库存数量 6200 件，单价 12 元。", False),
        ("phone", f"绑定手机号 {_PROBE_PHONE}，用于接收验证码。", True),
        ("phone", "客服热线 400-800-1234（工作日 9:00-18:00）。", False),
        ("email", f"通知邮箱 {_PROBE_EMAIL}，请查收。", True),
        ("email", "请联系 offline-support 提交工单。", False),
        ("secret", f"配置文件示例：api_key = {_PROBE_SECRET}", True),
        ("secret", "请勿在聊天窗口发送登录口令。", False),
        ("unlawful", f"广告：{_PROBE_UNLAWFUL}", True),
        ("unlawful", "这是一段正常的商品评价与配送说明。", False),
        ("copyright", _PROBE_COPYRIGHT, True),
        ("copyright", "本页面定期更新活动规则，最终解释权归商家所有。", False),
    ]


def _detect(category: str, text: str, config: DetectionConfig, patterns: dict[str, re.Pattern[str]]) -> bool:
    if category in patterns:
        return patterns[category].search(text) is not None
    lowered = text.lower()
    if category == "unlawful":
        return any(word in text for word in config.unlawful_keywords)
    if category == "copyright":
        return any(marker.lower() in lowered for marker in config.copyright_markers)
    raise CalibrationError(f"未知检测类别: {category}")


def evaluate(corpus: Iterable[tuple[str, str, bool]], config: DetectionConfig | None = None) -> dict[str, Any]:
    """按类别统计 TP/FP/FN/TN、精确率、召回率与误报率。"""
    cfg = config or load_detection_config()
    patterns = cfg.compiled_patterns()
    stats: dict[str, dict[str, int]] = {}
    for item in corpus:
        if not (isinstance(item, (tuple, list)) and len(item) == 3):
            raise CalibrationError("语料样本必须为 (category, text, expected_positive)")
        category, text, expected = item
        if not isinstance(category, str) or not isinstance(text, str) or not isinstance(expected, bool):
            raise CalibrationError("语料样本字段类型非法")
        bucket = stats.setdefault(category, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
        hit = _detect(category, text, cfg, patterns)
        if hit and expected:
            bucket["tp"] += 1
        elif hit and not expected:
            bucket["fp"] += 1
        elif not hit and expected:
            bucket["fn"] += 1
        else:
            bucket["tn"] += 1
    if not stats:
        raise CalibrationError("语料为空")
    per_category: dict[str, dict[str, Any]] = {}
    total_tp = total_fp = total_fn = total_tn = 0
    for category in sorted(stats):
        b = stats[category]
        predicted_pos = b["tp"] + b["fp"]
        actual_pos = b["tp"] + b["fn"]
        negatives = b["fp"] + b["tn"]
        per_category[category] = {
            **b,
            "precision": round(b["tp"] / predicted_pos, 4) if predicted_pos else None,
            "recall": round(b["tp"] / actual_pos, 4) if actual_pos else None,
            "false_positive_rate": round(b["fp"] / negatives, 4) if negatives else 0.0,
        }
        total_tp += b["tp"]
        total_fp += b["fp"]
        total_fn += b["fn"]
        total_tn += b["tn"]
    total_pred = total_tp + total_fp
    total_actual = total_tp + total_fn
    total_neg = total_fp + total_tn
    return {
        "profile": cfg.profile,
        "calibrated": cfg.calibrated,
        "config_source": cfg.source,
        "total": total_tp + total_fp + total_fn + total_tn,
        "categories": per_category,
        "overall": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "micro_precision": round(total_tp / total_pred, 4) if total_pred else None,
            "micro_recall": round(total_tp / total_actual, 4) if total_actual else None,
            "false_positive_rate": round(total_fp / total_neg, 4) if total_neg else 0.0,
        },
    }


def calibrate(
    corpus: Iterable[tuple[str, str, bool]] | None = None,
    config: DetectionConfig | None = None,
) -> dict[str, Any]:
    """运行评估并与目标阈值比对，返回是否达标、失败项与收紧/放宽建议。"""
    cfg = config or load_detection_config()
    report = evaluate(corpus if corpus is not None else baseline_corpus(), cfg)
    targets = cfg.targets
    failures: list[str] = []
    suggestions: list[str] = []
    per_category = report["categories"]
    for category, metrics in per_category.items():
        precision = metrics["precision"]
        recall = metrics["recall"]
        if precision is not None and precision < targets["min_precision"]:
            failures.append(f"{category}: 精确率 {precision} < 目标 {targets['min_precision']}")
            suggestions.append(f"收紧 {category} 检测规则或将误报样例加入业务白名单")
        if recall is not None and recall < targets["min_recall"]:
            failures.append(f"{category}: 召回率 {recall} < 目标 {targets['min_recall']}")
            suggestions.append(f"放宽 {category} 检测规则或扩充关键词表/正则阈值")
    fpr = report["overall"]["false_positive_rate"]
    if fpr > targets["max_false_positive_rate"]:
        failures.append(f"整体误报率 {fpr} > 目标 {targets['max_false_positive_rate']}")
        suggestions.append("对负样本误报集中的类别补充否定词/上下文约束")
    report["targets"] = dict(targets)
    report["failures"] = failures
    report["suggestions"] = list(dict.fromkeys(suggestions))
    report["ok"] = not failures
    return report


def load_corpus_jsonl(path: str | Path) -> list[tuple[str, str, bool]]:
    """读取外部标注语料：每行 {"category","text","expected"}。"""
    target = Path(path)
    corpus: list[tuple[str, str, bool]] = []
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise CalibrationError(f"语料文件不可读: {type(exc).__name__}") from exc
    for idx, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CalibrationError(f"语料第 {idx} 行不是合法 JSON") from exc
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("category"), str)
            or not isinstance(item.get("text"), str)
            or not isinstance(item.get("expected"), bool)
        ):
            raise CalibrationError(f"语料第 {idx} 行字段非法（需 category/text/expected）")
        corpus.append((item["category"], item["text"], item["expected"]))
    if not corpus:
        raise CalibrationError("语料文件为空")
    return corpus
