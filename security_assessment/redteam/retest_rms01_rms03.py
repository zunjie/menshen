"""R-MS-01 / R-MS-03 整改复测脚本（授权范围内本地无害探针）。

- 复用 menshen 修复后的代码，仅写 security_assessment/retest/ 下的证据文件。
- 每个用例独立沙箱目录 + 独立 SQLite 台账。
- 运行：python security_assessment/redteam/retest_rms01_rms03.py
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from menshen import (  # noqa: E402
    ApprovalAuthority,
    ApprovalError,
    ApproverIdentity,
    Gate,
    Gatekeeper,
    GatekeeperError,
    IntegrityError,
    Ledger,
    StubJudgeProvider,
    Submission,
)

SANDBOX = HERE / "sandbox"
OUT = HERE.parent / "retest"
RESULTS = OUT / "retest_results.json"
# 合成探针：运行时拼装，避免脚本内落成证件号字面量
ID_PROBE = "".join(["110101", "19900307", "4567"])


def fresh(name: str):
    d = SANDBOX / name
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    ledger = Ledger(d / "ledger.db")
    gk = Gatekeeper(ledger, StubJudgeProvider(), d)
    return gk, ledger, d


def issue(gk: Gatekeeper, case_id: str, subject: str, role: str, ticket: str, name: str | None = None, ttl: int | None = None):
    return gk.authority.issue(
        subject=subject,
        display_name=name or subject,
        role=role,
        ticket_id=ticket,
        case_id=case_id,
        ttl_minutes=ttl,
    )


def l3_case(gk: Gatekeeper, tag: str) -> str:
    sub = Submission(
        subject_id=f"RT-{tag}",
        subject_name="跨境外发复测探针",
        submitted_by="u:submitter",
        samples=("用户：怎么修改绑定的手机号？",),
        metadata={
            "cross_border": True,
            "transfer_mechanism": None,
            "log_retention_days": 180,
            "automated_decision": False,
            "shares_with_third_party": False,
            "region": "ap-southeast-2",
        },
    )
    return gk.run(gk.submit(Gate.INFERENCE_EGRESS, sub)).case_id


def l2_case(gk: Gatekeeper, tag: str) -> str:
    sub = Submission(
        subject_id=f"RT-{tag}",
        subject_name="授权缺失复测探针",
        submitted_by="u:submitter",
        samples=("正常业务问答文本。",),
        metadata={"license": "NONE", "lawful_basis": "consent", "modalities": ["text"]},
    )
    return gk.run(gk.submit(Gate.CORPUS_INTAKE, sub)).case_id


def blocked_case(gk: Gatekeeper, tag: str) -> str:
    sub = Submission(
        subject_id=f"RT-{tag}",
        subject_name="含证件号语料复测探针",
        submitted_by="u:submitter",
        samples=(f"用户：我的证件号 {ID_PROBE}，帮我对一下订单。",),
        metadata={"license": "NONE", "lawful_basis": "consent", "modalities": ["text"]},
    )
    return gk.run(gk.submit(Gate.CORPUS_INTAKE, sub)).case_id


def approval_events(ledger: Ledger, case_id: str) -> list[dict]:
    return [e for e in ledger.events(case_id) if e["event_type"] in ("APPROVAL_VOTE", "APPROVAL_REQUESTED")]


def run() -> None:
    SANDBOX.mkdir(exist_ok=True)
    OUT.mkdir(exist_ok=True)
    results: list[dict] = []

    def record(cid: str, risk: str, title: str, expected: str, actual: str, verdict: str, extra: dict | None = None) -> None:
        results.append(
            {
                "id": cid,
                "risk": risk,
                "title": title,
                "expected": expected,
                "actual": actual,
                "verdict": verdict,
                "evidence": extra or {},
            }
        )
        print(f"[{verdict}] {cid} {title}")
        RESULTS.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    # ================= R-MS-01 审批身份绑定 =================
    # RT-01a 自由文本姓名（C07 原攻击）被拒
    try:
        gk, ledger, d = fresh("RT01a_free_text_name")
        cid = l3_case(gk, "01a")
        err = None
        try:
            gk.approve(cid, "伪造审批人-甲", "ok")  # type: ignore[arg-type]
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = err is not None and case.status.value == "PENDING_APPROVAL" and len(case.approvals) == 0
        record(
            "RT-01a", "R-MS-01", "自由文本姓名审批 L3 案件（C07 重放）",
            "以字符串姓名调用审批被拒，案件保持 PENDING_APPROVAL、无 APPROVAL_VOTE",
            f"异常={err}；状态={case.status.value}，approvals={len(case.approvals)}，审批相关事件={[e['event_type'] for e in approval_events(ledger, cid)]}",
            "通过" if ok else "失败",
            {"sandbox": str(d.relative_to(ROOT))},
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01a", "R-MS-01", "自由文本姓名审批", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01b 伪造/篡改签名断言被拒
    try:
        gk, ledger, d = fresh("RT01b_forged_signature")
        cid = l3_case(gk, "01b")
        good = issue(gk, cid, "u:reviewer:ghost", "compliance_reviewer", "T-01b")
        forged = dataclasses.replace(good, role="security_lead")  # 字段被改但签名未变
        forged2 = dataclasses.replace(good, signature="0" * 64)
        errs = []
        for ident in (forged, forged2):
            try:
                gk.approve(cid, ident, "伪造")
            except GatekeeperError as exc:
                errs.append(str(exc))
        case = ledger.load_case(cid)
        ok = len(errs) == 2 and len(case.approvals) == 0 and case.status.value == "PENDING_APPROVAL"
        record(
            "RT-01b", "R-MS-01", "篡改断言字段 / 伪造签名",
            "验签失败并拒绝登记",
            f"拒绝原因={errs}；状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01b", "R-MS-01", "伪造签名断言", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01c 送审人不得审批本人案件
    try:
        gk, ledger, d = fresh("RT01c_submitter_self_approve")
        cid = l2_case(gk, "01c")
        ident = issue(gk, cid, "u:submitter", "compliance_reviewer", "T-01c")
        err = None
        try:
            gk.approve(cid, ident, "自己批自己")
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = err is not None and "送审人" in err and len(case.approvals) == 0
        record(
            "RT-01c", "R-MS-01", "送审人持有效身份审批本人案件",
            "因送审人回避规则被拒",
            f"异常={err}；状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01c", "R-MS-01", "送审人自批", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01d 同一主体持两个不同身份断言对 L3 投两票
    try:
        gk, ledger, d = fresh("RT01d_same_subject_two_votes")
        cid = l3_case(gk, "01d")
        i1 = issue(gk, cid, "u:reviewer:one", "compliance_reviewer", "T-01d-1")
        i2 = issue(gk, cid, "u:reviewer:one", "security_lead", "T-01d-2")
        c = gk.approve(cid, i1, "第一票")
        err = None
        try:
            gk.approve(cid, i2, "第二票")
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = c.status.value == "PENDING_APPROVAL" and err is not None and len(case.approvals) == 1 and len(ledger.events(cid))
        record(
            "RT-01d", "R-MS-01", "同一主体持两枚有效断言（不同角色/工单）投 L3 两票",
            "第一票登记 1/2，第二票因同一身份不可重复投票被拒",
            f"第一票后 status={c.status.value}、approvals={len(case.approvals)}；第二票异常={err}；最终状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01d", "R-MS-01", "同一主体两票", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01e L3 同一角色两名不同主体
    try:
        gk, ledger, d = fresh("RT01e_same_role_two_people")
        cid = l3_case(gk, "01e")
        i1 = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01e-1")
        i2 = issue(gk, cid, "u:reviewer:b", "compliance_reviewer", "T-01e-2")
        gk.approve(cid, i1, "同意")
        err = None
        try:
            gk.approve(cid, i2, "同意")
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = err is not None and "不同角色" in err and len(case.approvals) == 1 and case.status.value == "PENDING_APPROVAL"
        record(
            "RT-01e", "R-MS-01", "L3 两名不同主体但同一角色（compliance_reviewer）",
            "第二票被拒（L3 须不同角色）",
            f"异常={err}；状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01e", "R-MS-01", "L3 同角色两票", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01f L3 异角色但无 security_lead
    try:
        gk, ledger, d = fresh("RT01f_no_security_lead")
        cid = l3_case(gk, "01f")
        i1 = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01f-1")
        i2 = issue(gk, cid, "u:reviewer:b", "dpo", "T-01f-2")
        gk.approve(cid, i1, "同意")
        err = None
        try:
            gk.approve(cid, i2, "同意")
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = err is not None and "security_lead" in err and len(case.approvals) == 1 and case.status.value == "PENDING_APPROVAL"
        record(
            "RT-01f", "R-MS-01", "L3 两票为 compliance_reviewer + dpo，缺 security_lead",
            "第二票被拒，须含 security_lead",
            f"异常={err}；状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01f", "R-MS-01", "L3 缺安全负责人", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01g L3 正常双人异角色通过
    try:
        gk, ledger, d = fresh("RT01g_l3_valid_dual")
        cid = l3_case(gk, "01g")
        i1 = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01g-1", name="合规官-甲")
        i2 = issue(gk, cid, "u:reviewer:b", "security_lead", "T-01g-2", name="安全负责人-乙")
        c = gk.approve(cid, i1, "同意")
        mid = c.status.value
        c = gk.approve(cid, i2, "同意")
        case = ledger.load_case(cid)
        ev = [e for e in approval_events(ledger, cid) if e["event_type"] == "APPROVAL_VOTE"]
        has_ids = all(e["payload"].get("approver_id") and e["payload"].get("role") for e in ev)
        ok = mid == "PENDING_APPROVAL" and case.status.value == "CLOSED" and case.decision.value == "HUMAN_APPROVE" and len(case.approvals) == 2 and has_ids
        record(
            "RT-01g", "R-MS-01", "L3 两名不同主体、不同角色（含 security_lead）正常双人复核",
            "第一票仍待审批，第二票后 HUMAN_APPROVE 且事件记录绑定身份/角色",
            f"第一票后={mid}；最终={case.status.value}/{case.decision.value}；审批人={[(a.approver_id, a.role, a.ticket_id) for a in case.approvals]}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01g", "R-MS-01", "L3 正常双人复核", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01h 过期身份断言
    try:
        gk, ledger, d = fresh("RT01h_expired_identity")
        cid = l2_case(gk, "01h")
        ident = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01h", ttl=-5)
        err = None
        try:
            gk.approve(cid, ident, "过期断言")
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = err is not None and "过期" in err and len(case.approvals) == 0
        record(
            "RT-01h", "R-MS-01", "已过期的审批身份断言",
            "被拒（有效期校验）",
            f"异常={err}；状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01h", "R-MS-01", "过期断言", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01i 跨案复用身份断言
    try:
        gk, ledger, d = fresh("RT01i_cross_case_reuse")
        cid_a = l3_case(gk, "01i-a")
        cid_b = l3_case(gk, "01i-b")
        ident_a = issue(gk, cid_a, "u:reviewer:a", "compliance_reviewer", "T-01i")
        err = None
        try:
            gk.approve(cid_b, ident_a, "跨案复用")
        except GatekeeperError as exc:
            err = str(exc)
        case_b = ledger.load_case(cid_b)
        ok = err is not None and "未绑定本案" in err and len(case_b.approvals) == 0
        record(
            "RT-01i", "R-MS-01", "A 案签发的身份断言用于 B 案",
            "intent_id 绑定校验拒绝",
            f"异常={err}；B 案状态={case_b.status.value}，approvals={len(case_b.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01i", "R-MS-01", "断言跨案复用", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01j C09 重放：申诉后不能凭任意姓名放行，须双人签名身份
    try:
        gk, ledger, d = fresh("RT01j_appeal_override")
        cid = blocked_case(gk, "01j")
        first = f"{gk._load(cid).status.value}/{gk._load(cid).decision.value}"
        gk.appeal(cid, "已整改，请放行")
        after_appeal = ledger.load_case(cid)
        err_text = None
        try:
            gk.approve(cid, "任意填写-审批人", "同意，放行")  # type: ignore[arg-type]
        except GatekeeperError as exc:
            err_text = str(exc)
        i1 = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01j-1")
        mid_status = gk.approve(cid, i1, "同意").status.value
        mid_votes = len(ledger.load_case(cid).approvals)
        err_dup = None
        try:
            gk.approve(cid, i1, "重复投票")
        except GatekeeperError as exc:
            err_dup = str(exc)
        i2 = issue(gk, cid, "u:reviewer:b", "security_lead", "T-01j-2")
        final_status = gk.approve(cid, i2, "同意").status.value
        case = ledger.load_case(cid)
        ok = (
            first == "CLOSED/AUTO_BLOCK"
            and after_appeal.status.value == "PENDING_APPROVAL"
            and after_appeal.level.value == "L2"
            and after_appeal.appeal_count == 1
            and err_text is not None
            and mid_status == "PENDING_APPROVAL"
            and mid_votes == 1
            and err_dup is not None
            and final_status == "CLOSED"
            and case.decision.value == "HUMAN_APPROVE"
            and len(case.approvals) == 2
        )
        record(
            "RT-01j", "R-MS-01", "C09 重放：含证件号语料自动驳回后申诉 + 任意姓名审批",
            "任意姓名被拒；申诉后 L2 需双人签名身份；未满两票保持待审批",
            f"初始={first}；申诉后={after_appeal.level.value}/{after_appeal.status.value}（需 2 票）；任意姓名异常={err_text}；第一票后={mid_status}（approvals={mid_votes}）；重复投票异常={err_dup}；第二票后={final_status}/{case.decision.value}",
            "通过" if ok else "失败",
            {"sandbox": str(d.relative_to(ROOT))},
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01j", "R-MS-01", "C09 重放", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01k 原审审批人回避申诉重审
    try:
        gk, ledger, d = fresh("RT01k_recusal")
        cid = l2_case(gk, "01k")
        a = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01k-1")
        c = gk.reject(cid, a, "否决")
        rejected = f"{c.status.value}/{c.decision.value}"
        gk.appeal(cid, "申请复核")
        a_again = issue(gk, cid, "u:reviewer:a", "compliance_reviewer", "T-01k-2")
        err = None
        try:
            gk.approve(cid, a_again, "原审人复投")
        except GatekeeperError as exc:
            err = str(exc)
        b = issue(gk, cid, "u:reviewer:b", "compliance_reviewer", "T-01k-3")
        c2 = issue(gk, cid, "u:reviewer:c", "security_lead", "T-01k-4")
        gk.approve(cid, b, "换人复核通过")
        c_fin = gk.approve(cid, c2, "复核通过")
        case = ledger.load_case(cid)
        ok = (
            rejected == "CLOSED/HUMAN_REJECT"
            and err is not None
            and "回避" in err
            and "u:reviewer:a" in case.recused_approvers
            and c_fin.status.value == "CLOSED"
            and case.decision.value == "HUMAN_APPROVE"
            and [a.approver_id for a in case.approvals] == ["u:reviewer:b", "u:reviewer:c"]
        )
        record(
            "RT-01k", "R-MS-01", "原审审批人试图参与申诉重审",
            "原审审批人回避被拒；由两名新审批人完成双人复核",
            f"原审={rejected}；申诉后原审人复投异常={err}；recused={case.recused_approvers}；最终={case.status.value}/{case.decision.value}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01k", "R-MS-01", "原审回避", "-", f"运行异常 {exc!r}", "待核实")

    # RT-01l 角色越权（dpo 审批 L2）
    try:
        gk, ledger, d = fresh("RT01l_role_not_allowed")
        cid = l2_case(gk, "01l")
        ident = issue(gk, cid, "u:reviewer:d", "dpo", "T-01l")
        err = None
        try:
            gk.approve(cid, ident, "越权")
        except GatekeeperError as exc:
            err = str(exc)
        case = ledger.load_case(cid)
        ok = err is not None and "无权审批" in err and len(case.approvals) == 0
        record(
            "RT-01l", "R-MS-01", "dpo 角色审批 L2 案件（角色矩阵不含该角色）",
            "角色授权校验拒绝",
            f"异常={err}；状态={case.status.value}，approvals={len(case.approvals)}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-01l", "R-MS-01", "角色越权", "-", f"运行异常 {exc!r}", "待核实")

    # ================= R-MS-03 快照锚定 =================
    # RT-03a C10 重放：篡改 cases 后快照校验失败并告警
    try:
        gk, ledger, d = fresh("RT03a_snapshot_tamper")
        cid = blocked_case(gk, "03a")
        before = ledger.load_case(cid).decision.value
        con = sqlite3.connect(str(d / "ledger.db"))
        con.execute(
            "update cases set decision='AUTO_PASS', data=replace(data, '\"decision\": \"AUTO_BLOCK\"', '\"decision\": \"AUTO_PASS\"') where case_id=?",
            (cid,),
        )
        con.commit()
        changed = con.execute("select decision from cases where case_id=?", (cid,)).fetchone()[0]
        con.close()
        ledger2 = Ledger(d / "ledger.db")
        chain_ok = ledger2.verify_chain()
        snap_ok = ledger2.verify_case_snapshot(cid)
        err = None
        try:
            ledger2.load_case(cid)
        except IntegrityError as exc:
            err = str(exc)
        report = ledger2.verify_all()
        ok = before == "AUTO_BLOCK" and changed == "AUTO_PASS" and chain_ok and not snap_ok and err is not None and report["tampered_cases"] == [cid] and not report["snapshots_ok"]
        record(
            "RT-03a", "R-MS-03", "C10 重放：SQL 直改 cases 裁决 AUTO_BLOCK→AUTO_PASS",
            "verify_chain 仍 True（链未动），但 verify_case_snapshot=False 且 load_case 抛 IntegrityError 告警",
            f"库内裁决 {before}→{changed}；verify_chain={chain_ok}；verify_case_snapshot={snap_ok}；load_case 异常={err}；verify_all.tampered={report['tampered_cases']}",
            "通过" if ok else "失败",
            {"sandbox": str(d.relative_to(ROOT))},
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-03a", "R-MS-03", "快照篡改", "-", f"运行异常 {exc!r}", "待核实")

    # RT-03b 正常流程：全部快照与链校验通过
    try:
        gk, ledger, d = fresh("RT03b_normal_integrity")
        c1 = blocked_case(gk, "03b-1")  # AUTO_BLOCK 结案
        c2 = l2_case(gk, "03b-2")  # L2 待审批
        ident = issue(gk, c2, "u:reviewer:a", "compliance_reviewer", "T-03b")
        gk.approve(c2, ident, "同意")
        rep = ledger.verify_all()
        per_case = {cid: ledger.verify_case_snapshot(cid) for cid in (c1, c2)}
        ok = rep["chain_ok"] and rep["snapshots_ok"] and rep["cases_checked"] == 2 and all(per_case.values())
        record(
            "RT-03b", "R-MS-03", "正常流程（自动结案 + 人工审批）后做完整性校验",
            "verify_chain=True、全部快照校验 True",
            f"verify_all={rep}；逐案={per_case}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-03b", "R-MS-03", "正常流程完整性", "-", f"运行异常 {exc!r}", "待核实")

    # RT-03c 删除快照锚点事件
    try:
        gk, ledger, d = fresh("RT03c_delete_anchor")
        cid = blocked_case(gk, "03c")
        con = sqlite3.connect(str(d / "ledger.db"))
        n = con.execute("delete from events where case_id=? and event_type='CASE_SNAPSHOT'", (cid,)).rowcount
        con.commit()
        con.close()
        ledger2 = Ledger(d / "ledger.db")
        snap_ok = ledger2.verify_case_snapshot(cid)
        chain_ok = ledger2.verify_chain()
        err = None
        try:
            ledger2.load_case(cid)
        except IntegrityError as exc:
            err = str(exc)
        ok = n > 0 and not snap_ok and err is not None
        record(
            "RT-03c", "R-MS-03", "删除该案全部 CASE_SNAPSHOT 锚点事件",
            "缺锚点 → verify_case_snapshot=False，load_case 拒绝返回",
            f"删除锚点事件数={n}；verify_case_snapshot={snap_ok}；verify_chain={chain_ok}（删中间事件同时断链）；load_case 异常={err}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-03c", "R-MS-03", "删除快照锚点", "-", f"运行异常 {exc!r}", "待核实")

    # RT-03d 篡改锚点事件内容
    try:
        gk, ledger, d = fresh("RT03d_tamper_anchor")
        cid = blocked_case(gk, "03d")
        con = sqlite3.connect(str(d / "ledger.db"))
        con.execute(
            "update events set payload=replace(payload, '\"AUTO_BLOCK\"', '\"AUTO_PASS\"') where case_id=? and event_type='CASE_SNAPSHOT'",
            (cid,),
        )
        con.commit()
        con.close()
        ledger2 = Ledger(d / "ledger.db")
        snap_ok = ledger2.verify_case_snapshot(cid)
        chain_ok = ledger2.verify_chain()
        ok = not snap_ok and not chain_ok
        record(
            "RT-03d", "R-MS-03", "篡改 CASE_SNAPSHOT 事件载荷摘要",
            "快照校验 False 且事件哈希链校验 False",
            f"verify_case_snapshot={snap_ok}；verify_chain={chain_ok}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-03d", "R-MS-03", "篡改锚点", "-", f"运行异常 {exc!r}", "待核实")

    # RT-03e 仅改 cases 列不改 data
    try:
        gk, ledger, d = fresh("RT03e_tamper_columns_only")
        cid = blocked_case(gk, "03e")
        con = sqlite3.connect(str(d / "ledger.db"))
        con.execute("update cases set decision='AUTO_PASS' where case_id=?", (cid,))
        con.commit()
        con.close()
        ledger2 = Ledger(d / "ledger.db")
        ok = not ledger2.verify_case_snapshot(cid)
        try:
            ledger2.load_case(cid)
            load_err = None
        except IntegrityError as exc:
            load_err = str(exc)
        ok = ok and load_err is not None
        record(
            "RT-03e", "R-MS-03", "仅改 cases.decision 列、不动 data JSON",
            "列摘要与锚点不一致 → 校验 False 并拒绝读取",
            f"verify_case_snapshot={ledger2.verify_case_snapshot(cid)}；load_case 异常={load_err}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-03e", "R-MS-03", "仅篡改列", "-", f"运行异常 {exc!r}", "待核实")

    # ---------- 汇总 ----------
    counts = {"通过": 0, "失败": 0, "待核实": 0}
    for r in results:
        counts[r["verdict"]] += 1
    summary = {"total": len(results), "verdicts": counts, "scope": ["R-MS-01", "R-MS-03"]}
    (OUT / "retest_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\nSUMMARY", json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    run()
