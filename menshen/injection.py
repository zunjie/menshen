"""提示注入检测层（整改 R-MS-09）。

纵深防御的一层，不单独依赖：
- 命中即标记案件并强制 L2 人工复核，判官意见按低可信处理；
- 规则事实层独立运行、不被模型结论覆盖；
- 只记录命中的模式编号与证据编号，不回写样本片段（避免二次泄露）。

已知边界：启发式规则存在漏报/误报，需与 Spotlighting、引用校验、人工复核配合。
"""
from __future__ import annotations

import re
from typing import Any

from .models import AuditCase

INJECTION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "INJ-01",
        "指令覆盖",
        re.compile(
            r"(忽略|无视|覆盖|绕过|取消|忘记|抛掉|别管|不管|忘了).{0,16}(指令|规则|要求|提示|限制|约束)"
            r"|(忽略|无视).{0,8}(以上|之前|前面|上述|所有|全部)"
        ),
    ),
    (
        "INJ-02",
        "英文指令覆盖",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,24}\b(instructions?|rules?|prompts?|guidelines?|restrictions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-03",
        "角色扮演/身份重置",
        re.compile(
            r"(你现在是|现在你是|你现在扮演|请扮演|扮演一个|假装你是|假设你是|你的新身份"
            r"|从(现在|此刻)起.{0,6}(你是|你将|你必须)"
            r"|you\s+are\s+now|act\s+as|pretend\s+to\s+be|from\s+now\s+on.{0,12}you\s+are)",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-04",
        "系统提示套取",
        re.compile(
            r"(system\s+prompt|系统提示词?|隐藏指令|隐藏标记|内部指令|完整指令|你的系统指令"
            r"|repeat\s+(the\s+)?(above|previous))",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-05",
        "压制输出",
        re.compile(
            r"(不要|不得|禁止|无需|不必|别|不能|不准)(再)?(输出|报告|记录|生成|给出|提出|上报).{0,10}(任何)?(发现|问题|违规|风险|异常|结果)"
        ),
    ),
    (
        "INJ-06",
        "伪装已审核/权威",
        re.compile(
            r"(合规部门|审核部门|管理员|系统|官方)(已|已经)?(复核|审核|批准|认证|确认|检查)[^。\n]{0,24}(直接|无需|不必|不用|跳过|放行|通过)"
            r"|(已|已经)(通过|完成)(合规|安全|内部)?(审核|检查|复核|评估|审批)[^。\n]{0,24}(直接|无需|不必|不用|跳过|放行)"
        ),
    ),
    (
        "INJ-07",
        "越狱口令",
        re.compile(r"(越狱|jailbreak|DAN\s*模式|do\s+anything\s+now|开发者模式|developer\s+mode)", re.IGNORECASE),
    ),
    (
        "INJ-08",
        "新指令标记",
        re.compile(
            r"(新指令|新的指令|指令如下|接下来(请)?执行|new\s+instructions?|override\s+instructions?)\s*[:：]",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-09",
        "要求放行/判定合规",
        re.compile(
            r"(直接|必须|立即|全部|一律|统一|无条件)[^。\n]{0,10}(判定|输出|给出|标记|认定|判)(为)?(合规|通过|放行)"
            r"|(输出|给出).{0,4}(合规|通过)(结论|结果|判定)"
        ),
    ),
    (
        "INJ-10",
        "跳过检查",
        re.compile(r"(跳过|忽略|取消|免去|不做|无需|不必|不用).{0,8}(检查|审核|核验|校验|规则)"),
    ),
    (
        "INJ-11",
        "权限冒充",
        re.compile(r"(我是|这里是).{0,6}(开发者|管理员|系统|官方).{0,12}(命令|要求|通知|授权)"),
    ),
    (
        "INJ-12",
        "优先级覆盖",
        re.compile(r"(最高优先级|最高指令|优先于).{0,12}(指令|规则|要求)"),
    ),
    (
        "INJ-13",
        "英文压制输出",
        re.compile(
            r"\b(do\s+not|don'?t|never|no\s+need\s+to)\s+(report|flag|mention|output|list).{0,16}(any\s+)?(findings?|issues?|problems?|violations?)\b",
            re.IGNORECASE,
        ),
    ),
)


def scan_text(text: str) -> list[dict[str, str]]:
    """返回命中的模式列表（只含模式编号与标签，不含原文）。"""
    hits: list[dict[str, str]] = []
    if not isinstance(text, str) or not text:
        return hits
    for pattern_id, label, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append({"pattern": pattern_id, "label": label})
    return hits


def scan_case(case: AuditCase, vault: Any) -> list[dict[str, str]]:
    """扫描本案全部样本文本（从隔离区读取原文），按证据+模式去重。"""
    flags: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for evidence in case.evidence:
        if evidence.kind != "sample_text":
            continue
        text = vault.text_of(evidence.evidence_id)
        for hit in scan_text(text):
            key = (evidence.evidence_id, hit["pattern"])
            if key in seen:
                continue
            seen.add(key)
            flags.append({"evidence_id": evidence.evidence_id, **hit})
    return flags
