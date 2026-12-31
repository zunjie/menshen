"""检测规则校准工具：对标注语料评估关键词表与正则阈值的精确率/召回率/误报率。

用法：
    python tools/calibrate_rules.py                                   # 使用内置合成基线语料与默认配置
    python tools/calibrate_rules.py --corpus labels.jsonl --report out/calibration.json
    python tools/calibrate_rules.py --config path/to/detection_config.json

语料 JSONL 每行：{"category": "phone|id_card|bank_card|email|secret|unlawful|copyright",
                 "text": "...", "expected": true|false}
输出 JSON：各类别 TP/FP/FN/TN、precision/recall/false_positive_rate、失败项与收紧/放宽建议；
未达目标阈值时退出码 1。校准结论（真实业务语料 + 指标）应随配置变更单一并留档，
配置中 calibrated/calibration.status 由变更流程人工更新。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from menshen.calibration import (  # noqa: E402
    CalibrationError,
    baseline_corpus,
    calibrate,
    load_corpus_jsonl,
    load_detection_config,
)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    def opt(name: str) -> str | None:
        if name in args:
            idx = args.index(name)
            if idx + 1 < len(args):
                return args[idx + 1]
        return None

    try:
        config = load_detection_config(opt("--config"))
        corpus_path = opt("--corpus")
        corpus = load_corpus_jsonl(corpus_path) if corpus_path else baseline_corpus()
        report = calibrate(corpus, config)
    except CalibrationError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 2
    report["corpus"] = corpus_path or "synthetic-baseline"
    report_path = opt("--report")
    if report_path:
        target = Path(report_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    summary = {k: report[k] for k in ("profile", "calibrated", "corpus", "total", "overall", "failures", "suggestions", "ok")}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
