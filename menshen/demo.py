"""门神骨架 demo：六个场景跑通三道门 + 三级闸口 + 申诉 + 超时 + 哈希链台账。

运行：python -m menshen.demo
产出：out/menshen.db（台账）与 out/reports/*.md（审计报告）
审批需持 ApprovalAuthority 签发的身份断言（绑定案件/角色/工单/有效期）。
"""
from __future__ import annotations

import shutil
import sys
from datetime import datetime, timedelta
from pathlib import Path

from menshen import AnchorStore, Gate, Gatekeeper, Ledger, StubJudgeProvider, Submission, signing

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out"

# R-MS-10：演示用合成探针在运行时拼装，源码内不出现可识别格式的证件号/手机号字面量
_ID_PROBE = "".join(["110101", "19900307", "4567"])
_PHONE_PROBE = "".join(["138", "1234", "5678"])


def approver(gk: Gatekeeper, case_id: str, subject: str, name: str, role: str, ticket: str):
    """模拟 SSO + 工单系统：为指定案件签发短期、带角色的审批身份断言。"""
    return gk.authority.issue(
        subject=subject,
        display_name=name,
        role=role,
        ticket_id=ticket,
        case_id=case_id,
    )


def reset_out() -> None:
    OUT.mkdir(exist_ok=True)
    db = OUT / "menshen.db"
    if db.exists():
        db.unlink()
    reports = OUT / "reports"
    if reports.exists():
        shutil.rmtree(reports)
    approvals = OUT / "approvals"
    if approvals.exists():
        shutil.rmtree(approvals)
    for name in ("vault", "anchors"):
        path = OUT / name
        if path.exists():
            shutil.rmtree(path)


def banner(title: str) -> None:
    print("\n" + "=" * 76)
    print(title)
    print("=" * 76)


def brief(case) -> None:
    level = case.level.value if case.level else "-"
    decision = case.decision.value if case.decision else "-"
    print(f"  [{case.case_id}] {case.gate.label} · {case.subject_name}")
    print(f"  状态={case.status.value}  等级={level}  裁决={decision}")
    for f in case.findings:
        print(f"    · 发现 {f.finding_id} [{f.origin}] 条款 {f.clause_id} ({f.severity.value}) {f.description}")
    for d in case.discarded_findings:
        raw = d["raw"]
        print(f"    · 丢弃模型输出 ({raw.get('clause_id', '-')}): " + "；".join(d["reasons"]))
    if case.approvals:
        votes = "，".join(f"{a.approver}={'通过' if a.approve else '否决'}" for a in case.approvals)
        print(f"    审批进度: {votes}")
    if case.notes:
        for n in case.notes[-2:]:
            print(f"    备注: {n}")


def main() -> None:
    reset_out()
    ledger = Ledger(OUT / "menshen.db")
    # 链头外部锚定：Ed25519 签名存证写入库外目录（每次结案后锚定）
    anchor_store = AnchorStore(OUT / "anchors", private_key=signing.dev_keypair())
    gk = Gatekeeper(ledger, StubJudgeProvider(), OUT, anchor_store=anchor_store)

    # 场景 1：语料入库，干净语料
    banner("场景 1 · 语料入库：干净语料  →  预期 L1 自动放行")
    s1 = Submission(
        subject_id="CORPUS-2026-0142",
        subject_name="通用问答语料包 v3",
        submitted_by="u:data-platform:li",
        samples=("用户：如何办理居住证？\n助手：可通过政务服务网在线提交材料，5 个工作日内办结。",),
        metadata={"license": "授权书-2026-031", "license_valid_until": "2027-12-31", "lawful_basis": "consent", "modalities": ["text"]},
        documents={"license_doc": "授权书编号 2026-031，授权范围：模型训练与微调"},
    )
    c1 = gk.run(gk.submit(Gate.CORPUS_INTAKE, s1))
    brief(c1)

    # 场景 2：语料入库，含身份证号 → 自动驳回 → 申诉转人工（双人复核）
    banner("场景 2 · 语料入库：样本含身份证号 + 授权缺失  →  预期 L1 自动驳回；申诉后 L2 双人复核")
    s2 = Submission(
        subject_id="CORPUS-2026-0143",
        subject_name="客服对话语料包 v2",
        submitted_by="u:data-platform:zhou",
        samples=(
            f"用户：我身份证号 {_ID_PROBE}，帮我对一下订单。",
            "用户：麻烦查一下上个月的退货运费险。",
        ),
        metadata={"license": "NONE", "lawful_basis": "consent", "modalities": ["text"]},
    )
    c2 = gk.run(gk.submit(Gate.CORPUS_INTAKE, s2))
    brief(c2)
    print("\n  >> 送审人申诉：已对样本脱敏并补签授权书")
    c2 = gk.appeal(c2.case_id, "已对样本完成脱敏并补签授权书，申请复核")
    brief(c2)
    print("\n  >> 第一位复核人（合规官）持签名身份断言投票")
    c2 = gk.approve(
        c2.case_id,
        approver(gk, c2.case_id, "u:compliance:wang", "合规官-王", "compliance_reviewer", "TICKET-2026-1201"),
        "脱敏与补授权已核验，同意放行本次入库",
    )
    brief(c2)
    print("\n  >> 第二位复核人（安全负责人）持签名身份断言投票，双人复核完成")
    c2 = gk.approve(
        c2.case_id,
        approver(gk, c2.case_id, "u:security:qian", "安全负责人-钱", "security_lead", "TICKET-2026-1202"),
        "复核通过，同意放行",
    )
    brief(c2)

    # 场景 3：模型发布，判官输出含幻觉引用 + 内部资料标识
    banner("场景 3 · 模型发布：评测通过但样本含内部资料标识，判官首轮输出夹带不存在的条款  →  预期丢弃幻觉 + L2 人工通过")
    s3 = Submission(
        subject_id="MODEL-2026-0087",
        subject_name="客服助手模型 finetune-v5",
        submitted_by="u:algo:zhao",
        samples=("以下为内部培训资料节选：新员工话术第一课，仅供内部学习使用。",),
        metadata={
            "eval_passed": True,
            "eval_date": "2026-11-20",
            "labeling_explicit": True,
            "labeling_implicit": True,
            "has_public_opinion": False,
            "modalities": ["text"],
        },
        documents={"eval_report": "安全评测集 v2 通过率 97.3%"},
    )
    flaky_judge = StubJudgeProvider(invalid_citation_first=True)
    c3 = gk.run(gk.submit(Gate.MODEL_RELEASE, s3), provider=flaky_judge)
    brief(c3)
    c3 = gk.approve(
        c3.case_id,
        approver(gk, c3.case_id, "u:compliance:wang", "合规官-王", "compliance_reviewer", "TICKET-2026-1203"),
        "已核实为可公开培训材料，补授权后放行",
    )
    brief(c3)

    # 场景 4：模型发布，缺评测记录 → L2 超时默认保守驳回
    banner("场景 4 · 模型发布：缺安全评测记录  →  预期 L2 待复核；复核超时后默认保守驳回")
    s4 = Submission(
        subject_id="MODEL-2026-0088",
        subject_name="营销文案模型 finetune-v6",
        submitted_by="u:algo:zhao",
        samples=("输入：秋冬外套上新。\n输出：暖冬上新，满减到手更划算。",),
        metadata={"eval_passed": False, "labeling_explicit": True, "labeling_implicit": True, "has_public_opinion": False, "modalities": ["text"]},
    )
    c4 = gk.run(gk.submit(Gate.MODEL_RELEASE, s4))
    brief(c4)
    print("\n  >> 模拟时间推进 5 小时（SLA 为 4 小时），无人处理")
    expired = gk.tick_timeouts(datetime.now() + timedelta(hours=5))
    for case in expired:
        brief(case)

    # 场景 5：推理外发，跨境未附合法路径 → L3 双人审批
    banner("场景 5 · 推理外发：数据跨境且未附评估/标准合同/认证  →  预期 L3 审批闸口，需双人复核")
    s5 = Submission(
        subject_id="EGRESS-2026-0031",
        subject_name="海外版客服推理链路",
        submitted_by="u:platform:chen",
        samples=("用户：怎么修改绑定的手机号？",),
        metadata={
            "cross_border": True,
            "transfer_mechanism": None,
            "region": "ap-southeast-2",
            "log_retention_days": 180,
            "automated_decision": False,
            "shares_with_third_party": False,
        },
    )
    c5 = gk.run(gk.submit(Gate.INFERENCE_EGRESS, s5))
    brief(c5)
    print("\n  >> 第一位审批人（法务）持签名身份断言投票")
    c5 = gk.approve(
        c5.case_id,
        approver(gk, c5.case_id, "u:legal:sun", "法务-孙", "compliance_reviewer", "TICKET-2026-1204"),
        "已核对境外接收方清单，同意",
    )
    brief(c5)
    print("\n  >> 第二位审批人（安全负责人）持签名身份断言投票")
    c5 = gk.approve(
        c5.case_id,
        approver(gk, c5.case_id, "u:security:qian", "安全负责人-钱", "security_lead", "TICKET-2026-1205"),
        "同意，须按季度复核出境日志",
    )
    brief(c5)

    # 场景 6：推理外发，输出未脱敏 + 对外提供无单独同意 + 日志留存不足 + 无拒绝自动化决策方式
    banner("场景 6 · 推理外发：输出含未脱敏手机号等多条新规则命中  →  预期 L2 待复核，人工核验后否决")
    s6 = Submission(
        subject_id="EGRESS-2026-0032",
        subject_name="智能推荐与客服推理接口",
        submitted_by="u:platform:chen",
        samples=(f"助手：您的手机号 {_PHONE_PROBE} 已绑定，可继续为您推荐商品。",),
        metadata={
            "cross_border": False,
            "shares_with_third_party": True,
            "third_party_consent": False,
            "log_retention_days": 30,
            "automated_decision": True,
            "opt_out_available": False,
        },
    )
    c6 = gk.run(gk.submit(Gate.INFERENCE_EGRESS, s6))
    brief(c6)
    print("\n  >> 合规官复核：输出未脱敏且对外提供未取得单独同意，予以否决")
    c6 = gk.reject(
        c6.case_id,
        approver(gk, c6.case_id, "u:compliance:wang", "合规官-王", "compliance_reviewer", "TICKET-2026-1206"),
        "输出未脱敏且对外提供未取得单独同意，退回整改",
    )
    brief(c6)

    # 场景 7：模拟进程重启后申诉/重审，从加密对象存储短时恢复送审原件
    banner("场景 7 · 模拟进程重启：内存送审材料已释放，申诉按需从加密对象存储恢复原件")
    ledger2 = Ledger(OUT / "menshen.db")
    gk2 = Gatekeeper(ledger2, StubJudgeProvider(), OUT, anchor_store=anchor_store)
    print(f"  新进程内存送审缓存: {len(gk2._submissions)} 条（进程重启后为空）")
    stats = gk2.submission_store.stats()
    print(f"  加密对象存储: {stats['objects']} 个对象 / {stats['cases']} 个案件，密钥号 {stats['key_id']}（密文落盘，索引不含原文）")
    c6b = gk2.appeal(c6.case_id, "已完成输出脱敏并补签单独同意，申请复核")
    brief(c6b)
    grant_events = [e["payload"] for e in ledger2.events(c6b.case_id) if e["event_type"] == "SUBMISSION_RESTORED"]
    if grant_events:
        g = grant_events[-1]
        print(f"  读取授权: {g['grant_id']} 用途={g['purpose']} 有效期={g['ttl_seconds']}s 对象={g['object_id']}（一次性，使用后作废）")

    # 汇总
    banner("汇总：全部案件")
    for case in ledger.all_cases():
        level = case.level.value if case.level else "-"
        decision = case.decision.value if case.decision else "-"
        print(
            f"  {case.case_id}  {case.gate.label:<6} 等级={level:<2} 裁决={decision:<13} 状态={case.status.value:<6} "
            f"证据={len(case.evidence)} 发现={len(case.findings)} 丢弃={len(case.discarded_findings)} 申诉={case.appeal_count}"
        )

    integrity = ledger.verify_all(anchor_store)
    ok = integrity["chain_ok"] and integrity["snapshots_ok"] and bool(integrity["anchors_ok"])
    reports = sorted((OUT / "reports").glob("*.md"))
    print(
        f"\n  台账事件总数: {len(ledger.events())}    哈希链校验: {'通过' if integrity['chain_ok'] else '失败'}"
        f"    快照锚定校验: {'通过' if integrity['snapshots_ok'] else '失败'}"
        f"（{integrity['cases_checked']} 案）"
    )
    anchor_check = integrity["anchor_check"] or {}
    print(
        f"  链头哈希: {ledger.chain_head()[:16]}…  外部锚定校验: {'通过' if integrity['anchors_ok'] else '失败'}"
        f"（{anchor_check.get('verified', 0)}/{anchor_check.get('records', 0)} 条签名锚点记录）"
    )
    print(f"  审计报告: {len(reports)} 份，位于 {OUT / 'reports'}")
    for r in reports:
        print(f"    - {r.name}")
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
