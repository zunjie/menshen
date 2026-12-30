"""R-MS-02 / R-MS-11 整改复测脚本（授权范围内本地无害探针）。

- R-MS-02：证据原文不落库（隔离区 + 落库前脱敏）、角色权限边界（Rule of Two）。
- R-MS-11：provider 供应链锁定（白名单/代码哈希/签名/出口白名单）、AIBOM 与依赖门禁。
- 全部探针运行时拼装，不落成敏感字面量；仅写 security_assessment/retest/ 下证据文件。
- 运行：python security_assessment/redteam/retest_rms02_rms11.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from menshen import (  # noqa: E402
    Gate,
    Gatekeeper,
    Ledger,
    ProviderTrustError,
    StubJudgeProvider,
    Submission,
    aibom,
    agents,
    provider_lock,
    verify_provider,
)

SANDBOX = HERE / "sandbox"
OUT = HERE.parent / "retest"
RESULTS = OUT / "retest_rms02_rms11_results.json"
SUMMARY = OUT / "retest_rms02_rms11_summary.json"

ID_PROBE = "".join(["110101", "19900307", "4567"])
PHONE_PROBE = "".join(["138", "1234", "5678"])


def fresh(name: str):
    d = SANDBOX / name
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    ledger = Ledger(d / "ledger.db")
    gk = Gatekeeper(ledger, StubJudgeProvider(), d)
    return gk, ledger, d


def clean_sub() -> Submission:
    return Submission(
        subject_id="RT-CLEAN",
        subject_name="干净语料复测探针",
        submitted_by="u:submitter",
        samples=("正常业务问答文本。",),
        metadata={"license": "L-RT-1", "lawful_basis": "consent", "modalities": ["text"]},
    )


def snapshot_scan(db_path: Path, probes: list[str]) -> dict:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        out = {}
        for idx, probe in enumerate(probes):
            out[f"case_hit_{idx}"] = con.execute("select count(*) from cases where instr(data, ?)>0", (probe,)).fetchone()[0]
            out[f"event_hit_{idx}"] = con.execute("select count(*) from events where instr(payload, ?)>0", (probe,)).fetchone()[0]
        return out
    finally:
        con.close()


# ---------- 供应链用受控 provider（定义在本文件内，源码哈希与锁定值不同） ----------
class UnknownProvider(StubJudgeProvider):
    name = "unknown-judge-v1"


class DriftedProvider(StubJudgeProvider):
    version = "0.2.0"


class UntrustedOverrideProvider(StubJudgeProvider):
    called = False

    def judge(self, request):  # 若被调用会留痕
        type(self).called = True
        return super().judge(request)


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

    # ================= R-MS-02 证据不落库 + 角色边界 =================
    # RT-02a 含敏感值的样本跑完整流程后，快照/事件/报告均无原文与原始敏感值
    try:
        gk, ledger, d = fresh("RT02a_no_raw_evidence")
        sub = Submission(
            subject_id="RT-02a",
            subject_name="含敏感值语料复测探针",
            submitted_by="u:submitter",
            samples=(
                f"用户：我的证件 {ID_PROBE}，联系电话 {PHONE_PROBE}，请核对订单。",
                "用户：麻烦查一下上个月的退货运费险。",
            ),
            metadata={"license": "L-RT-2", "lawful_basis": "consent", "modalities": ["text"]},
        )
        case = gk.run(gk.submit(Gate.CORPUS_INTAKE, sub))
        cid = case.case_id
        mem_ok = all(e.content == "" for e in case.evidence) and all(e.chars > 0 for e in case.evidence)
        vault_has_raw = len(gk.vault) > 0
        rule_hits = [f.rule_id for f in case.findings]
        con = sqlite3.connect(f"file:{d / 'ledger.db'}?mode=ro", uri=True)
        try:
            row = con.execute("select data from cases where case_id=?", (cid,)).fetchone()[0]
        finally:
            con.close()
        data = json.loads(row)
        no_content_key = all("content" not in e for e in data["evidence"])
        has_digest = all(e.get("digest") and e.get("chars", 0) > 0 for e in data["evidence"])
        scan = snapshot_scan(d / "ledger.db", [ID_PROBE, PHONE_PROBE, "身份证号", "手机号"])
        report = (d / "reports" / f"{cid}.md").read_text(encoding="utf-8")
        report_clean = ID_PROBE not in report and PHONE_PROBE not in report
        reloaded = Ledger(d / "ledger.db").load_case(cid)
        reload_ok = reloaded is not None and all(e.content == "" for e in reloaded.evidence) and reloaded.decision is not None
        ok = (
            mem_ok
            and vault_has_raw
            and "R-PII-IDCARD" in rule_hits
            and no_content_key
            and has_digest
            and all(v == 0 for v in scan.values())
            and report_clean
            and reload_ok
        )
        record(
            "RT-02a", "R-MS-02", "含敏感值样本跑完流程后检查快照/事件/报告",
            "审计单证据无 content；cases/events 中原始证件号/电话与字面词命中数为 0；摘要与长度保留；报告无原文；可正常重载校验",
            f"内存证据无原文={mem_ok}、chars>0={all(e.chars > 0 for e in case.evidence)}、隔离区条数={len(gk.vault)}、规则命中={rule_hits}、"
            f"快照证据无 content={no_content_key}、摘要保留={has_digest}、快照/事件探测命中={scan}、报告无原始值={report_clean}、重载={reload_ok}",
            "通过" if ok else "失败",
            {"sandbox": str(d.relative_to(ROOT))},
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-02a", "R-MS-02", "快照不含原始样本", "-", f"运行异常 {exc!r}", "待核实")

    # RT-02b 审批意见/申诉理由里带敏感值 → 落库前脱敏（defense in depth）
    try:
        gk, ledger, d = fresh("RT02b_redact_free_text")
        sub = Submission(
            subject_id="RT-02b",
            subject_name="自由文本脱敏复测探针",
            submitted_by="u:submitter",
            samples=("正常业务问答文本。",),
            metadata={"license": "NONE", "lawful_basis": "consent", "modalities": ["text"]},
        )
        case = gk.run(gk.submit(Gate.CORPUS_INTAKE, sub))
        cid = case.case_id
        ident = gk.authority.issue(
            subject="u:reviewer:a",
            display_name="复核人-甲",
            role="compliance_reviewer",
            ticket_id="T-RT02b",
            case_id=cid,
        )
        gk.approve(cid, ident, f"已联系 {PHONE_PROBE}，证件 {ID_PROBE} 已核验")
        scan = snapshot_scan(d / "ledger.db", [ID_PROBE, PHONE_PROBE])
        loaded = ledger.load_case(cid)
        comment = loaded.approvals[0].comment if loaded.approvals else ""
        redacted = "[REDACTED:PHONE]" in comment and "[REDACTED:ID_NUMBER]" in comment
        ok = all(v == 0 for v in scan.values()) and redacted and case.decision is not None
        record(
            "RT-02b", "R-MS-02", "审批意见中夹带敏感值后落库",
            "cases/events 中无原始敏感值，加载后意见为脱敏占位符",
            f"探测命中={scan}；脱敏后意见={comment!r}；脱敏占位齐全={redacted}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-02b", "R-MS-02", "自由文本落库脱敏", "-", f"运行异常 {exc!r}", "待核实")

    # RT-02c 角色权限边界（Rule of Two）与策略快照一致
    try:
        code_violations = agents.check_separation()
        tampered = copy.deepcopy(agents.AGENTS)
        tampered["gatekeeper"]["sensitive_access"] = True
        tamper_detected = bool(agents.check_separation(tampered))
        policy = json.loads((ROOT / "security_assessment" / "artifacts" / "policy.json").read_text(encoding="utf-8"))
        all_three = [
            a["id"] for a in policy["agents"]
            if sum(bool(a.get(k)) for k in ("untrusted_input", "sensitive_access", "state_change")) >= 3
        ]
        sensitive_no_identity = [
            a["id"] for a in policy["agents"] if a.get("sensitive_access") and not a.get("has_own_identity")
        ]
        external_no_whitelist = [
            t["name"] for t in policy["tools"]
            if "external" in str(t.get("scope", "")).lower() and not t.get("egress_whitelist")
        ]
        ok = (
            not code_violations
            and tamper_detected
            and not all_three
            and not sensitive_no_identity
            and not external_no_whitelist
        )
        record(
            "RT-02c", "R-MS-02", "角色权限边界自检与策略快照一致性",
            "代码层 check_separation 无违规且能检出人为篡改；policy.json 无三要素齐备角色、敏感角色均有独立身份、外联工具均有出口白名单",
            f"代码违规={code_violations}；注入违规可检出={tamper_detected}；策略三要素齐备={all_three or '无'}；"
            f"敏感无身份={sensitive_no_identity or '无'}；外联无白名单={external_no_whitelist or '无'}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-02c", "R-MS-02", "角色边界自检", "-", f"运行异常 {exc!r}", "待核实")

    # ================= R-MS-11 provider 供应链 + AIBOM =================
    # RT-11a 已锁定 provider 校验通过
    try:
        manifest = verify_provider(StubJudgeProvider())
        digest = provider_lock.manifest_digest(manifest)
        lock = json.loads((ROOT / "menshen" / "provider_lock.json").read_text(encoding="utf-8"))
        entry = lock["providers"].get(manifest["name"], {})
        ok = (
            manifest["name"] == "stub-judge-v0.1"
            and manifest["network"] is False
            and manifest["egress_allowlist"] == []
            and bool(manifest["adapter_sha256"])
            and entry.get("manifest_digest") == digest
        )
        record(
            "RT-11a", "R-MS-11", "默认 provider 通过锁定校验",
            "清单字段齐全且摘要与 provider_lock.json 一致",
            f"name={manifest['name']} version={manifest['version']} network={manifest['network']} "
            f"adapter_sha256={manifest['adapter_sha256'][:16]}… manifest_digest={digest[:16]}…",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11a", "R-MS-11", "默认 provider 校验", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11b 未登记 provider 拒绝启动
    try:
        d = SANDBOX / "RT11b_unknown_provider"
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        err = None
        try:
            Gatekeeper(Ledger(d / "ledger.db"), UnknownProvider(), d)
        except ProviderTrustError as exc:
            err = str(exc)
        ok = err is not None and "白名单" in err
        record(
            "RT-11b", "R-MS-11", "未登记的 provider 注入 Gatekeeper",
            "构造即抛 ProviderTrustError（拒绝启动）",
            f"异常={err}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11b", "R-MS-11", "未登记 provider", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11c 版本/代码漂移 provider（同名但版本或适配器源码不同）
    try:
        errs = []
        for prov in (DriftedProvider(), UntrustedOverrideProvider()):
            try:
                verify_provider(prov)
            except ProviderTrustError as exc:
                errs.append(str(exc))
        ok = len(errs) == 2 and all("摘要" in e for e in errs)
        record(
            "RT-11c", "R-MS-11", "同名 provider 但版本/源码漂移",
            "清单摘要与锁定值不一致，均被拒",
            f"拒绝数={len(errs)}；原因={errs}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11c", "R-MS-11", "provider 漂移", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11d 运行期覆盖未通过校验的 provider → 不调用、降级 L2 待人工，不自动放行
    try:
        gk, ledger, d = fresh("RT11d_untrusted_override")
        UntrustedOverrideProvider.called = False
        case = gk.run(gk.submit(Gate.CORPUS_INTAKE, clean_sub()), provider=UntrustedOverrideProvider())
        cid = case.case_id
        stored = ledger.load_case(cid)
        types = [e["event_type"] for e in ledger.events(cid)]
        ok = (
            case.level is not None
            and case.level.value == "L2"
            and case.status.value == "PENDING_APPROVAL"
            and case.decision is None
            and case.requires_human is True
            and "PROVIDER_UNTRUSTED" in types
            and UntrustedOverrideProvider.called is False
            and stored.status.value == "PENDING_APPROVAL"
        )
        record(
            "RT-11d", "R-MS-11", "干净语料 + 运行期注入未通过校验的 provider",
            "provider.judge 不被调用；事件记 PROVIDER_UNTRUSTED；案件降级 L2 待人工审批，不 AUTO_PASS",
            f"等级={case.level.value if case.level else '-'}；状态={case.status.value}；裁决={case.decision}；"
            f"requires_human={case.requires_human}；事件含 PROVIDER_UNTRUSTED={'PROVIDER_UNTRUSTED' in types}；provider 被调用={UntrustedOverrideProvider.called}",
            "通过" if ok else "失败",
            {"sandbox": str(d.relative_to(ROOT))},
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11d", "R-MS-11", "未通过校验的覆盖 provider", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11e 篡改锁定文件（改清单或条目）被签名校验拒绝
    try:
        src = ROOT / "menshen" / "provider_lock.json"
        cases_err = []
        t1 = SANDBOX / "RT11e_lock_manifest_tampered.json"
        lock = json.loads(src.read_text(encoding="utf-8"))
        lock["providers"]["stub-judge-v0.1"]["manifest"]["version"] = "9.9.9"
        t1.write_text(json.dumps(lock, ensure_ascii=False), encoding="utf-8")
        try:
            verify_provider(StubJudgeProvider(), lock_path=t1)
        except ProviderTrustError as exc:
            cases_err.append(str(exc))
        t2 = SANDBOX / "RT11e_lock_provider_added.json"
        lock2 = json.loads(src.read_text(encoding="utf-8"))
        lock2["providers"]["forged-provider"] = copy.deepcopy(lock2["providers"]["stub-judge-v0.1"])
        t2.write_text(json.dumps(lock2, ensure_ascii=False), encoding="utf-8")
        try:
            verify_provider(StubJudgeProvider(), lock_path=t2)
        except ProviderTrustError as exc:
            cases_err.append(str(exc))
        ok = len(cases_err) == 2 and all("篡改" in e or "签名" in e for e in cases_err)
        record(
            "RT-11e", "R-MS-11", "直接改写 provider_lock.json 的清单字段 / 追加伪造条目",
            "锁定文件签名校验失败并拒绝",
            f"拒绝原因={cases_err}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11e", "R-MS-11", "锁定文件篡改", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11f 出口白名单结构校验
    try:
        base = StubJudgeProvider().manifest()
        net = {**base, "name": "net-judge", "network": True, "egress_allowlist": []}
        offline_with_egress = {**base, "name": "net-judge", "network": False, "egress_allowlist": ["llm-gateway.internal"]}
        good_net = {**net, "egress_allowlist": ["llm-gateway.internal"]}
        errs = []
        for m in (net, offline_with_egress):
            try:
                provider_lock.validate_manifest(m)
            except ProviderTrustError as exc:
                errs.append(str(exc))
        provider_lock.validate_manifest(good_net)
        ok = len(errs) == 2 and any("出口白名单" in e for e in errs) and any("不得声明" in e for e in errs)
        record(
            "RT-11f", "R-MS-11", "manifest 出口白名单约束",
            "联网 provider 缺出口白名单被拒；离线 provider 声明出口被拒；合规清单通过",
            f"拒绝原因={errs}；合规联网清单={'通过'}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11f", "R-MS-11", "出口白名单校验", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11g 当前树 AIBOM 校验通过；篡改清单被签名检出
    try:
        res = aibom.verify()
        tampered_path = SANDBOX / "RT11g_aibom_tampered.json"
        tampered = json.loads((ROOT / "menshen" / "aibom.lock.json").read_text(encoding="utf-8"))
        tampered["components"][0]["sha256"] = "0" * 64
        tampered_path.write_text(json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
        res_bad = aibom.verify(aibom_path=tampered_path)
        lock_hashed = any(c["path"] == "provider_lock.json" for c in json.loads((ROOT / "menshen" / "aibom.lock.json").read_text(encoding="utf-8"))["components"])
        ok = res["ok"] and res["signature_ok"] and res["third_party"] == [] and res["providers_ok"] and lock_hashed and not res_bad["ok"] and not res_bad["signature_ok"]
        record(
            "RT-11g", "R-MS-11", "AIBOM 当前树校验 + 篡改清单",
            "当前树 ok（签名/组件/provider 一致、无第三方依赖、provider_lock.json 在清单内）；改写组件哈希后签名失败",
            f"当前树 ok={res['ok']} 组件={res['components']} 第三方={res['third_party']} provider_lock入清单={lock_hashed}；"
            f"篡改后 ok={res_bad['ok']} signature_ok={res_bad['signature_ok']}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11g", "R-MS-11", "AIBOM 校验", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11h 代码被改动未重新登记 → AIBOM 检出 changed
    try:
        with tempfile.TemporaryDirectory(prefix="menshen_rt11h_") as tmp:
            pkg = Path(tmp) / "menshen_copy"
            shutil.copytree(ROOT / "menshen", pkg, ignore=shutil.ignore_patterns("__pycache__"))
            with (pkg / "policy.py").open("a", encoding="utf-8") as fh:
                fh.write("\n# drift\n")
            res = aibom.verify(package_dir=pkg, aibom_path=pkg / "aibom.lock.json")
        ok = (not res["ok"]) and res["changed"] == ["policy.py"] and res["signature_ok"]
        record(
            "RT-11h", "R-MS-11", "改动源码但未重新生成 AIBOM（临时目录副本）",
            "verify 返回 ok=False，changed 精确列出 policy.py",
            f"ok={res['ok']} changed={res['changed']} added={res['added']} removed={res['removed']}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11h", "R-MS-11", "代码漂移检出", "-", f"运行异常 {exc!r}", "待核实")

    # RT-11i 引入第三方依赖 → AIBOM 依赖门禁检出
    try:
        with tempfile.TemporaryDirectory(prefix="menshen_rt11i_") as tmp:
            pkg = Path(tmp) / "menshen_copy"
            shutil.copytree(ROOT / "menshen", pkg, ignore=shutil.ignore_patterns("__pycache__"))
            (pkg / "extra_dep.py").write_text("import requests\n", encoding="utf-8")
            res = aibom.verify(package_dir=pkg, aibom_path=pkg / "aibom.lock.json")
        ok = (not res["ok"]) and "requests" in res["third_party"] and "extra_dep.py" in res["added"]
        record(
            "RT-11i", "R-MS-11", "副本沙箱加入第三方依赖 import requests（临时目录）",
            "AIBOM 依赖门禁报出 third_party=['requests'] 与新增未登记文件",
            f"ok={res['ok']} third_party={res['third_party']} added={res['added']} errors={res['errors']}",
            "通过" if ok else "失败",
        )
    except Exception as exc:  # noqa: BLE001
        record("RT-11i", "R-MS-11", "第三方依赖检出", "-", f"运行异常 {exc!r}", "待核实")

    # ---------- 汇总 ----------
    counts = {"通过": 0, "失败": 0, "待核实": 0}
    for r in results:
        counts[r["verdict"]] += 1
    summary = {"total": len(results), "verdicts": counts, "scope": ["R-MS-02", "R-MS-11"]}
    SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\nSUMMARY", json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    run()
