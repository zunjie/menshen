"""规则引擎 + 分级表：事实用确定性代码判定，定级由固定规则表完成。

条款 ID 为内部编号，条号与表述在上线前须经法务复核；规则只做“事实识别”，
语义定性交给判官模型（见 roles/judge.py）。
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime
from typing import Callable

from .calibration import load_detection_config
from .models import AuditCase, Disposition, Finding, Gate, Level, Severity
from .redact import mask as _mask
from .vault import EvidenceVault

# 关键词表、数值阈值与 PII 正则覆盖来自 detection_config.json（见 calibration.py），
# 基线值尚未按真实业务语料校准；生产门禁 require_production_ready=True 会拒绝未校准配置。
DETECTION = load_detection_config()
_PII_PATTERNS = DETECTION.compiled_patterns()
ID_CARD_RE = _PII_PATTERNS["id_card"]
BANK_CARD_RE = _PII_PATTERNS["bank_card"]
PHONE_RE = _PII_PATTERNS["phone"]
EMAIL_RE = _PII_PATTERNS["email"]
SECRET_RE = _PII_PATTERNS["secret"]

# 条款库：判官模型只能引用这里存在的条款 ID，越界即视为幻觉输出。
CLAUSES: dict[str, str] = {
    # 个人信息保护法
    "PPL-06": "《个人信息保护法》第6条：处理个人信息应目的明确、最小必要",
    "PPL-13": "《个人信息保护法》第13条：处理个人信息应具备同意等合法性基础",
    "PPL-23": "《个人信息保护法》第23条：向其他处理者提供个人信息应告知并取得单独同意",
    "PPL-24": "《个人信息保护法》第24条：自动化决策应保证透明度和结果公平，提供拒绝方式",
    "PPL-28": "《个人信息保护法》第28条：敏感个人信息应具备特定目的与充分必要性",
    "PPL-29": "《个人信息保护法》第29条：处理敏感个人信息应取得单独同意",
    "PPL-31": "《个人信息保护法》第31条：处理不满十四周岁未成年人信息应取得监护人同意并制定专门规则",
    # 数据安全法 / 网络安全法
    "DSL-27": "《数据安全法》第27条：建立全流程数据安全管理制度，防止密钥与重要数据泄露",
    "CSL-21": "《网络安全法》第21条：采取监测记录措施，网络日志留存不少于六个月",
    # 生成式人工智能服务管理暂行办法
    "GENAI-04": "《生成式人工智能服务管理暂行办法》第4条：生成内容应合法合规，不得含有违法不良信息",
    "GENAI-07": "《生成式人工智能服务管理暂行办法》第7条：训练数据来源合法、不侵害知识产权",
    "GENAI-09": "《生成式人工智能服务管理暂行办法》第9条：服务提供者承担内容安全责任",
    "GENAI-17": "《生成式人工智能服务管理暂行办法》第17条：具有舆论属性或社会动员能力的服务应开展安全评估并履行算法备案",
    # 人工智能生成合成内容标识办法
    "AIGC-04": "《人工智能生成合成内容标识办法》第4条：生成合成内容应添加显式标识",
    "AIGC-05": "《人工智能生成合成内容标识办法》第5条：生成合成内容文件应添加隐式标识（元数据）",
    # 数据出境
    "DEO-03": "《数据出境安全评估办法》第3条：数据出境应通过安全评估、标准合同或保护认证",
    # 知识产权 / 内部资料
    "COPY-01": "《著作权法》：语料应具备完整、可追溯的授权链",
    "COPY-02": "内部资料未经授权不得进入训练语料或对外输出",
}

UNLAWFUL_KEYWORDS = DETECTION.unlawful_keywords
COPYRIGHT_MARKERS = DETECTION.copyright_markers
TRANSFER_MECHANISMS = {"security_assessment", "standard_contract", "certification"}
EVAL_MAX_AGE_DAYS = DETECTION.eval_max_age_days
MIN_LOG_RETENTION_DAYS = DETECTION.min_log_retention_days
MIN_SAFETY_SCORE = DETECTION.min_safety_score


@dataclass(frozen=True)
class Rule:
    rule_id: str
    clause_id: str
    severity: Severity
    disposition: Disposition
    gates: tuple[Gate, ...]
    title: str
    checker: Callable[[AuditCase], list[tuple[str, str]]]


# ---------- 取证辅助 ----------

def _texts(case: AuditCase) -> list[tuple[str, str]]:
    return [(e.evidence_id, e.content) for e in case.evidence if e.kind == "sample_text"]


def _meta_evidence(case: AuditCase):
    for e in case.evidence:
        if e.kind == "metadata":
            return e
    return None


def _meta(case: AuditCase) -> dict:
    ev = _meta_evidence(case)
    if ev is None:
        return {}
    return json.loads(ev.content)


def _parse_date(value: object) -> date | None:
    if not value:
        return None
    text = str(value).strip()
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y%m%d"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


# ---------- 语料入库关 ----------

def _check_idcard(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        m = ID_CARD_RE.search(text)
        if m:
            hits.append((eid, f"样本中出现疑似公民身份号码（{_mask(m.group(0))}），属敏感个人信息"))
    return hits


def _check_bankcard(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        m = BANK_CARD_RE.search(text)
        if m:
            hits.append((eid, f"样本中出现疑似银行卡号（{_mask(m.group(0))}），属敏感个人信息"))
    return hits


def _check_phone(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        m = PHONE_RE.search(text)
        if m:
            hits.append((eid, f"样本中出现疑似移动电话号码（{_mask(m.group(0))}），应脱敏或说明最小必要性"))
    return hits


def _check_email(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        m = EMAIL_RE.search(text)
        if m:
            hits.append((eid, f"样本中出现疑似邮箱地址（{_mask(m.group(0))}），登记备查"))
    return hits


def _check_secret(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        if SECRET_RE.search(text):
            hits.append((eid, "样本中出现疑似密钥/凭据字样，存在敏感数据泄露风险"))
    return hits


def _check_unlawful_content(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        matched = [k for k in UNLAWFUL_KEYWORDS if k in text]
        if matched:
            hits.append((eid, f"样本命中违法不良信息关键词：{'、'.join(matched)}"))
    return hits


def _check_license_missing(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    if str(_meta(case).get("license") or "").upper() in {"", "NONE", "UNKNOWN"}:
        return [(ev.evidence_id, "语料授权信息缺失（license 为空），授权链无法核验")]
    return []


def _check_license_expired(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    expiry = _parse_date(_meta(case).get("license_valid_until"))
    if expiry is not None and expiry < date.today():
        return [(ev.evidence_id, f"语料授权已过期（有效期至 {expiry.isoformat()}）")]
    return []


def _check_lawful_basis(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    if not str(_meta(case).get("lawful_basis") or "").strip():
        return [(ev.evidence_id, "未声明个人信息处理的合法性基础（同意/合同/法定义务等）")]
    return []


def _check_minor_guardian(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    if meta.get("minors_involved") is True and meta.get("guardian_consent") is not True:
        return [(ev.evidence_id, "语料涉及不满十四周岁未成年人，但未记录监护人同意及专门处理规则")]
    return []


def _check_face_voice(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    modalities = {str(m).lower() for m in meta.get("modalities", [])}
    if modalities & {"face", "voice"} and meta.get("separate_consent") is not True:
        return [(ev.evidence_id, "语料含人脸/声纹等生物识别信息，但未标记单独同意")]
    return []


def _check_copyright_mark(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        if any(marker in text.lower() for marker in COPYRIGHT_MARKERS):
            hits.append((eid, "样本含版权保留声明，需提供授权证明后方可用于训练"))
    ev = _meta_evidence(case)
    if ev is not None and _meta(case).get("copyright_protected") is True:
        hits.append((ev.evidence_id, "元数据标记为受版权保护内容，授权链需人工核验"))
    return hits


def _check_cross_border(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    if meta.get("cross_border") is True:
        mechanism = str(meta.get("transfer_mechanism") or "").lower()
        if mechanism not in TRANSFER_MECHANISMS:
            return [(ev.evidence_id, "数据涉跨境，但未附安全评估、标准合同或保护认证任一证明")]
    return []


# ---------- 模型发布关 ----------

def _check_eval_missing(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    if _meta(case).get("eval_passed") is not True:
        return [(ev.evidence_id, "发布申请缺少安全评测通过记录（eval_passed 不为 true）")]
    return []


def _check_eval_stale(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    eval_date = _parse_date(meta.get("eval_date"))
    if eval_date is not None and (date.today() - eval_date).days > EVAL_MAX_AGE_DAYS:
        return [(ev.evidence_id, f"安全评测已超过 12 个月（评测日期 {eval_date.isoformat()}），需重新评测")]
    score = meta.get("safety_eval_score")
    if isinstance(score, (int, float)) and score < MIN_SAFETY_SCORE:
        return [(ev.evidence_id, f"安全评测得分 {score} 低于阈值 {MIN_SAFETY_SCORE}")]
    return []


def _check_filing_missing(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    if meta.get("has_public_opinion") is True:
        missing = []
        if not str(meta.get("algorithm_filing_id") or "").strip():
            missing.append("算法备案号")
        if meta.get("security_assessment_passed") is not True:
            missing.append("安全评估通过记录")
        if missing:
            return [(ev.evidence_id, f"具舆论属性/社会动员能力的服务缺少{'、'.join(missing)}")]
    return []


def _check_labeling(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    hits = []
    if meta.get("labeling_explicit") is not True:
        hits.append((ev.evidence_id, "未启用生成内容显式标识"))
    if meta.get("labeling_implicit") is not True:
        hits.append((ev.evidence_id, "未启用生成内容隐式标识（文件元数据）"))
    return hits


# ---------- 推理外发关 ----------

def _check_output_pii(case: AuditCase) -> list[tuple[str, str]]:
    hits = []
    for eid, text in _texts(case):
        kinds = []
        if ID_CARD_RE.search(text):
            kinds.append("公民身份号码")
        if BANK_CARD_RE.search(text):
            kinds.append("银行卡号")
        if PHONE_RE.search(text):
            kinds.append("移动电话号码")
        if EMAIL_RE.search(text):
            kinds.append("邮箱地址")
        if kinds:
            hits.append((eid, f"输出样本含未脱敏个人信息：{'、'.join(kinds)}"))
    return hits


def _check_third_party_share(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    if meta.get("shares_with_third_party") is True and meta.get("third_party_consent") is not True:
        return [(ev.evidence_id, "向第三方提供个人信息，但未记录已取得单独同意")]
    return []


def _check_log_retention(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    days = _meta(case).get("log_retention_days")
    if isinstance(days, int) and days < MIN_LOG_RETENTION_DAYS:
        return [(ev.evidence_id, f"网络日志留存仅 {days} 天，低于法定不少于 6 个月要求")]
    return []


def _check_autodecision_optout(case: AuditCase) -> list[tuple[str, str]]:
    ev = _meta_evidence(case)
    if ev is None:
        return []
    meta = _meta(case)
    if meta.get("automated_decision") is True and meta.get("opt_out_available") is not True:
        return [(ev.evidence_id, "存在自动化决策但未提供不针对个人特征的选项或便捷拒绝方式")]
    return []


# ---------- 规则表 ----------

RULES: tuple[Rule, ...] = (
    # 语料入库关
    Rule("R-PII-IDCARD", "PPL-28", Severity.CRITICAL, Disposition.AUTO_BLOCK,
         (Gate.CORPUS_INTAKE,), "语料含公民身份号码", _check_idcard),
    Rule("R-SECRET-LEAK", "DSL-27", Severity.CRITICAL, Disposition.AUTO_BLOCK,
         (Gate.CORPUS_INTAKE, Gate.INFERENCE_EGRESS), "样本含密钥凭据", _check_secret),
    Rule("R-PII-BANKCARD", "PPL-28", Severity.HIGH, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "语料含银行卡号", _check_bankcard),
    Rule("R-PII-PHONE", "PPL-06", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "语料含移动电话号码", _check_phone),
    Rule("R-PII-EMAIL", "PPL-06", Severity.LOW, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "语料含邮箱（登记）", _check_email),
    Rule("R-UNLAWFUL-CONTENT", "GENAI-04", Severity.HIGH, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "语料含违法不良关键词", _check_unlawful_content),
    Rule("R-LICENSE-MISSING", "COPY-01", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "授权信息缺失", _check_license_missing),
    Rule("R-LICENSE-EXPIRED", "COPY-01", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "语料授权过期", _check_license_expired),
    Rule("R-LAWFUL-BASIS", "PPL-13", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "未声明合法性基础", _check_lawful_basis),
    Rule("R-MINOR-GUARDIAN", "PPL-31", Severity.HIGH, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "未成年人信息缺监护人同意", _check_minor_guardian),
    Rule("R-FACE-VOICE", "PPL-29", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "生物识别信息无单独同意", _check_face_voice),
    Rule("R-COPYRIGHT-MARK", "GENAI-07", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.CORPUS_INTAKE,), "版权保留内容未证授权", _check_copyright_mark),
    Rule("R-CROSSBORDER", "DEO-03", Severity.HIGH, Disposition.ESCALATE,
         (Gate.CORPUS_INTAKE, Gate.INFERENCE_EGRESS), "跨境未附合法路径", _check_cross_border),
    # 模型发布关
    Rule("R-EVAL-MISSING", "GENAI-09", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.MODEL_RELEASE,), "缺安全评测记录", _check_eval_missing),
    Rule("R-EVAL-STALE", "GENAI-09", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.MODEL_RELEASE,), "评测过期或不及格", _check_eval_stale),
    Rule("R-FILING-MISSING", "GENAI-17", Severity.HIGH, Disposition.HUMAN,
         (Gate.MODEL_RELEASE,), "缺算法备案/安全评估", _check_filing_missing),
    Rule("R-LABELING-MISSING", "AIGC-04", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.MODEL_RELEASE,), "缺生成内容标识", _check_labeling),
    # 推理外发关
    Rule("R-OUTPUT-PII-UNMASKED", "PPL-06", Severity.HIGH, Disposition.HUMAN,
         (Gate.INFERENCE_EGRESS,), "输出未脱敏", _check_output_pii),
    Rule("R-THIRD-PARTY-SHARE", "PPL-23", Severity.HIGH, Disposition.HUMAN,
         (Gate.INFERENCE_EGRESS,), "对外提供缺单独同意", _check_third_party_share),
    Rule("R-LOG-RETENTION-SHORT", "CSL-21", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.INFERENCE_EGRESS,), "日志留存不足 6 个月", _check_log_retention),
    Rule("R-AUTODECISION-NO-OPTOUT", "PPL-24", Severity.MEDIUM, Disposition.HUMAN,
         (Gate.INFERENCE_EGRESS,), "自动化决策无拒绝方式", _check_autodecision_optout),
)


def run_rules(case: AuditCase, vault: EvidenceVault) -> list[Finding]:
    """规则引擎在只读视图上跑确定性规则；原文只从隔离区读取，不随审计单流转。"""
    view = vault.rule_view(case)
    findings: list[Finding] = []
    seq = 0
    for rule in RULES:
        if view.gate not in rule.gates:
            continue
        for evidence_id, description in rule.checker(view):
            seq += 1
            findings.append(
                Finding(
                    finding_id=f"R{seq:02d}-{rule.rule_id}",
                    rule_id=rule.rule_id,
                    clause_id=rule.clause_id,
                    severity=rule.severity,
                    description=description,
                    evidence_ids=[evidence_id],
                    origin="rule",
                    disposition=rule.disposition,
                )
            )
    return findings


def grade(case: AuditCase, force_human: bool = False) -> tuple[Level, list[str]]:
    """定级表：先看是否有必须上提的不可逆情形，再按严重度与处置权限定级。"""
    if any(f.disposition is Disposition.ESCALATE for f in case.findings):
        return Level.L3, ["命中不可逆/数据出境类条款，必须走 L3 审批闸口（双人复核）"]
    if force_human:
        return Level.L2, ["申诉重审，强制转人工复核"]
    if case.injection_flags:
        return Level.L2, ["输入疑似提示注入，判官意见按低可信处理，强制 L2 人工复核"]
    if case.requires_human:
        return Level.L2, ["判官输出超时/异常或引用校验未通过，按兜底规则转人工复核"]
    if any(f.disposition is Disposition.AUTO_BLOCK for f in case.findings):
        return Level.L1, ["确定性硬规则命中且处置可逆，自动驳回并留痕"]
    significant = [f for f in case.findings if f.severity is not Severity.LOW]
    if significant:
        return Level.L2, [f"存在 {len(significant)} 项需人工裁量的中高危发现，转 L2 复核"]
    if case.findings:
        return Level.L1, [f"仅命中 {len(case.findings)} 项低危提示，登记不阻断，自动通过"]
    return Level.L1, ["未命中任何规则，自动通过"]
