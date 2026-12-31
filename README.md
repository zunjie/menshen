# 门神 · AI 安全合规审计智能体

零外部依赖，Python 3.11+ 标准库即可运行。面向 AI 系统与工程环境的安全合规工具集：

- **合规审计**：三道门审批、三级闸口（L1/L2/L3）、证据隔离区、哈希链台账、Ed25519 审批身份断言与工单校验、加密送审对象存储、外部锚定存证、并发锁与幂等键、Rule of Two 角色边界、规则复核与检测校准、Ed25519 供应链锁定与 AIBOM（KMS/HSM 桥接 + 独立 CI/流水线门禁、报告与校验证明）、按角色短时解密取证通道、多窗口抽样送审、SQLite 共享预算/限流、版本化注入规则库、受控展开审批视图、多渲染器净化与 FAILED 终态失败报告；
- **在线防护**：17 条核心规则 + 5 条扩展规则（语义分类器/不可解析载荷/多模态）的双向防火墙、可插拔分类器、流式与多模态检查、共享限流统计、canary 自动注入、加密原文隔离升级、OpenAI 兼容 HTTP 网关（鉴权、限流、fail-closed、管理端点）；
- **技术审计**：网络 `NET-01~14`、数据 `DATA-01~14`、代码 `CODE-01~14`、日志 `LOG-01~14` 共 56 条确定性规则，统一 6 节报告与哈希链台账留痕。

## 跑通 demo

```bash
python -m menshen.demo           # 离线三道门审批演示
python -m menshen.firewall_demo  # 在线双向防火墙演示（16 个场景，含流式/多模态/共享存储）
python -m menshen.gateway_demo   # 真实 HTTP 网关演示（17 条规则端到端）
python -m menshen.audit_demo     # 网络 / 数据 / 代码 / 日志四类技术审计演示
python -m unittest discover -s tests -p "test_*.py"   # 合规/防火墙/网关/四类审计/生产化加固单元测试
```

`menshen.demo` 产出：`out/menshen.db`（哈希链事件台账 + 案件快照）、`out/reports/*.md`（每案一份审计报告）、`out/approvals/*.approval.md`（待审批案件的审批视图）、`out/vault/`（加密送审对象存储与索引）与 `out/anchors/anchors.jsonl`（外部签名锚定记录）；场景 7 模拟进程重启，用新 `Ledger`/`Gatekeeper` 申诉并凭一次性授权从加密存储恢复送审原件。demo 每次重跑会清空 `out/` 下对应产物后重建。
`menshen.firewall_demo` 产出：`out/firewall/firewall.db`（同一格式哈希链台账，含 `FW_*` 决策事件与 `FW_ESCALATED` 升级事件）、`out/firewall/quarantine/`（加密原文隔离区与本地主密钥）、`out/firewall/approvals/*.approval.md`（升级案件的审批视图），每次重跑重建 `out/firewall/`。
`menshen.gateway_demo` 在 `127.0.0.1` 随机端口启动真实网关（离线演示模型），用 18 个场景触发全部 17 条核心规则，产出 `out/gateway/gateway.db`（含 `FW_*` 决策事件），每次重跑重建 `out/gateway/`。
`menshen.audit_demo` 产出：`out/audit/audit.db`（同一格式哈希链台账，含 `NET_/DATA_/CODE_/LOG_AUDIT_FINDING` 与 `*_AUDIT_COMPLETED` 事件）与 `out/audit/reports/*.md|*.json`（每次审计 6 节报告），演示网络安全包（含 Nmap XML 导入）、数据合规包（干净 PASS / 风险 FAIL）、代码 fixture 审计、日志合规包（干净 PASS / 风险 FAIL）共 5 段场景，并在末尾执行 `verify_all()` 校验整链与快照。

## 目录

| 文件 | 角色 | 职责与边界 |
|---|---|---|
| `models.py` | — | `AuditCase` / `Evidence` / `Finding` / `Approval` 与序列化；证据落库不含 `content`，快照整体脱敏 |
| `redact.py` | 脱敏 | 统一识别公民身份号码/电话/银行卡/邮箱/密钥凭据，落库与报告前替换为 `[REDACTED:*]` |
| `vault.py` | 证据隔离区 + 加密送审存储 | 隔离区提供规则引擎与判官两个只读临时视图，不落库、不进快照，`purge_case` 释放内存；`SubmissionStore` 以 `MSV1\|nonce\|密文\|tag` 加密落盘送审原件（SHAKE-256 密钥流 + HMAC-SHA256 先加密后认证），`ReadGrant` 一次性/限用途/绑定主体与角色（`appeal/reaudit/run/audit/forensic`）/短时（1~900s）授权读取并校验摘要 |
| `forensics.py` | 按角色短时解密取证 | 角色白名单（`forensics_investigator` 180s/submission、`security_lead` 120s/submission、`compliance_reviewer` 60s/evidence）与可见范围；经 `SubmissionStore(purpose="forensic", role=…)` 签发一次性授权返回 `ForensicLease`，到期/关闭即清空明文，拒绝/授权/解密失败/关闭全程写台账且事件不含原文 |
| `agents.py` | 角色边界 | 十一个角色（含在线防火墙、在线网关、网络安全审计、数据安全审计、代码安全审计、日志安全审计）的工具/权限声明（Rule of Two）与 `check_separation()` 启动自检 |
| `inputs.py` | 输入校验 | 送审单 schema 校验（字段类型/长度/取值/数组），校验失败进入 `FAILED` 终态并记 `VALIDATION_ERROR`，不回显原值 |
| `injection.py` + `injection_patterns.json` | 注入检测 | 外置版本化规则库（当前 24 组、14 类、含严重度与 24 正例 + 8 负例自检），加载时严格校验、非法即 `InjectionConfigError` fail-closed；输出命中模式编号/类别/严重度与证据编号（不落原文）；`python -m menshen.injection --check|--list|--scan` |
| `budget.py` | 调用预算与限流 | 每日 token / 每日调用次数 / 每分钟滑动窗口限流；`reserve()/settle()` 原子预留并按实际结算；默认进程内计数，可注入 `SqliteBudgetStore` 共享存储（`BEGIN IMMEDIATE` 事务防多实例超卖，按 `namespace` 隔离）；超限抛 `BudgetExceeded` |
| `policy.py` | 规则引擎 + 分级表 | 事实类硬规则（正则、元数据核验）与定级表，**定级不交给模型**；只读隔离区视图执行 |
| `providers.py` | 模型接入层 | `LLMProvider` 协议（含 `manifest()` 供应链清单）+ 离线 `StubJudgeProvider` |
| `provider_lock.py` + `provider_lock.json` | 供应链锁定 | provider 白名单、适配器源码哈希、清单与条目 **Ed25519 签名**（整份锁定文件 + 每个条目双重签名）、出口白名单校验；旧版 HMAC 锁定直接拒绝 |
| `aibom.py` + `aibom.lock.json` | AIBOM | 全包文件 sha256、provider 清单、import 依赖白名单（stdlib-only）与整表 Ed25519 签名；`verify` 报告 `added/removed/changed/third_party`；`tools/aibom_ci.py` 在 CI 独立 job 产出报告/摘要/证明并上传 artifact |
| `supply_chain.py` + `supply_chain_trust.json` | 供应链密钥与信任根 | `Signer` 协议；`LocalSigner`（私钥文件 POSIX 须 0600 / 种子）/ `KmsBridgeSigner`（stdin-stdout 子进程，不经过 shell、超时 15s、响应 ≤4KB、公钥自校验，异常 fail-closed）；公钥信任根与 `ensure_trust(rotate=…)` 防悄悄换钥 |
| `roles/collector.py` | 取证员 | 只读拉取样本并写入隔离区，返回含摘要与长度的证据元数据；不判断、不写台账 |
| `roles/judge.py` | 判官 | 从隔离区取样本组请求（定界符 Spotlighting、单样本 4,000 字符 / 整包 20,000 字符上限）；超限按**多窗口抽样**（默认首/中/尾 3 窗）并在送审前脱敏，记录窗口偏移/省略字符/`redacted`；**强制引用校验**（条款须在 `CLAUSES`、证据编号须存在、`evidence_quote` 须出自引用证据原文或脱敏文本）；与规则同条款同证据的判定标已佐证，否则 `needs_corroboration`；无写权限 |
| `roles/scribe.py` | 书吏 | 只写不改；报告支持 `markdown/html/text` 三渲染器并按目标渲染器净化（Markdown 转义结构字符、HTML 完整实体转义 + CSP、纯文本去控制/双向字符），章节集合固定；规则事实与模型意见分栏并加“未核实”标注；审批视图默认折叠模型文本，受控展开需签名身份断言 + 理由并记 `APPROVAL_VIEW_EXPANDED`；`write_failure_report` 为 FAILED 终态追加“失败说明”章节 |
| `approval.py` | 闸口规则 | `ApprovalAuthority` 持私钥签发 `ApproverIdentity`，`PublicKeyVerifier` 仅持公钥验签（Ed25519，含签发方/算法/key_id/有效期上限/时钟偏差）；角色矩阵、票数（L2=1、L3=2、申诉重审≥2）、SLA、超时默认保守 |
| `signing.py` | 非对称签名 | 纯标准库 Ed25519（RFC 8032 测试向量已验）+ `KeyStore` 可信公钥集（按 key_id 索引、启用/吊销、拒绝含 seed 条目）+ 私钥文件 0600；CLI `python -m menshen.signing keygen --out <dir>` |
| `tickets.py` | 工单对接 | `TicketSystem.check_binding` 校验工单存在/状态/案件/主体/角色三方一致；`LocalTicketRegistry`（可严格或 dev 自动登记、禁止改绑）；`HttpTicketClient` 仅 HTTPS（内网可显式 allow_http）、主机白名单、禁止重定向、响应限 64KB、超时上限 30s，任何异常 fail-closed |
| `ledger.py` | 台账 | 追加式事件哈希链 + 案件快照锚定；写入前脱敏；SQLite authorizer 限制 `cases` 仅 `save_case` 可写、`events` 仅可追加、禁止 DDL；`case_locks` 案件级 TTL 锁、`idempotency` 幂等表（仅存键摘要）、`counters` 原子编号；`verify_all(anchor_store)` 同时报告链/快照/锚点与 legacy 状态；提供 `backfill_anchors` 与 `rebuild_legacy_ledger` 显式迁移 |
| `anchor.py` | 外部锚定 | `AnchorStore` 将链头（ledger_id/seq/head_hash/event_count）追加到 `anchors.jsonl`，记录哈希链 + Ed25519 签名并 fsync；`verify(ledger)` 可发现整链重算、截断、换库与日志篡改；`export_backup` 导出只读（0444）事件+快照备份；CLI `tools/anchor_ledger.py` |
| `rules_review.py` + `rules_review.json` | 规则复核 | 21 条规则 / 18 条条款的法务复核台账（`pending_legal_review`/`in_review`/`approved`/`rejected`），`approved` 须填复核人/日期/生效日；`production_readiness()` / `Gatekeeper(require_production_ready=True)` 未通过拒绝启动；规则备注与 `CASE_GRADED` 事件标注待复核数量 |
| `calibration.py` + `detection_config.json` | 检测校准 | `DetectionConfig` 集中关键词表、阈值与 PII 正则（`policy.py` 启动时加载）；`build_config` 严格校验；`evaluate` 按类别统计 TP/FP/FN/TN、precision/recall/FPR；`calibrate` 对照目标阈值给出收紧/放宽建议；支持 JSONL 标注语料与 `tools/calibrate_rules.py` |
| `firewall.py` | 在线防火墙 | 推理请求/响应双向实时拦截：17 条核心规则 + 5 条扩展规则（语义分类器 FW-IN-08/OUT-07、不可解析载荷 FW-IN-09、多模态 FW-MM-01/02）；决策 `ALLOW/FLAG/REDACT/BLOCK`（优先级 BLOCK>REDACT>FLAG>ALLOW，支持 `rule_actions` 覆盖与 `high_sensitivity()` 预设）；属性级 fail-closed（分类器/规则异常 FW-SYS-01、留痕失败 FW-SYS-02）；支持 gzip/zlib/多层 URL 解码、流式 `open_stream/stream_input/stream_output`、多模态 `screen_multimodal`、自动 canary 与 `prepare_system_prompt`、加密原文隔离与 `escalate(gatekeeper, decision)` 无重传/自动升级；决策写同一哈希链台账（事件 `FW_<PHASE>_<ACTION>`，不落原文与命中片段） |
| `firewall_classifier.py` | 语义分类器 | `SemanticClassifier` 协议与 `SemanticSignal`；内置 `HeuristicSemanticClassifier`（越狱角色、假设绕过、多轮诱导、隐写/同形字，仅输出 FLAG 线索），可注入模型/外部内容审核分类器，输出格式非法或异常由防火墙 fail-closed |
| `firewall_store.py` | 防火墙共享状态 | `FirewallStore` 协议、`MemoryFirewallStore`（进程内）与 `SqliteFirewallStore`（`BEGIN IMMEDIATE` 原子限流、锁冲突退避重试、namespace 隔离、计数/规则命中聚合）；输入输出按 `request_id` 配对，未配对输出同样受限流约束 |
| `firewall_demo.py` | 防火墙演示 | 16 个场景：放行、注入拦截、输入脱敏、Base64/URL 编码规避、不可见字符、输出脱敏、canary 泄露、内部资料标记、限流、隔离区升级审计、语义分类器/多轮、gzip 与不可解析载荷、多模态、流式、共享存储与自动 canary、高敏策略与自动升级 |
| `gateway.py` | 在线网关 | OpenAI 兼容 HTTP 服务（`POST /v1/chat/completions`）：API Key 鉴权、请求 schema 校验、输入/输出双向防火墙（传入对话历史供多轮分类器使用）、默认把 canary 注入上游系统提示（`inject_canary=False` 可关闭）、可注入 `SqliteFirewallStore` 共享限流统计、上游转发（离线回显或 `HttpUpstreamBackend`）、fail-closed；`/healthz`、`/admin/stats`、`/admin/ledger/verify`、`/metrics`；17 条核心规则经真实 HTTP 链路落地，响应带 `X-Menshen-*` 决策头与 `menshen` 摘要 |
| `gateway_demo.py` | 网关演示 | 启动真实 HTTP 网关，18 个场景覆盖 17 条核心规则（含 `FW-SYS-01/02` 故障注入、`FW-RL-01` 限流、管理接口校验） |
| `audit.py` | 技术审计公共层 | 四域统一抽象（`AuditDomain`/`AuditFinding`/`AuditReport`/`AuditVerdict`）：结论分级、摘要 `digest`、6 节 Markdown 报告（`md_cell` 转义）、台账留痕（`<PREFIX>_AUDIT_FINDING`/`<PREFIX>_AUDIT_COMPLETED`）、`safe_audit_filename` 防路径穿越、CLI 退出码 |
| `netaudit.py` | 网络安全审计 | 14 条确定性规则（NET-01~14）审计网络配置包：明文协议、TLS/证书、暴露端口、防火墙过宽、邮件认证、DNS、分段、资产清单、无线/VPN、日志留存、HTTP 头/Cookie、SNMP；支持 Nmap XML 导入与暴露面降级 |
| `dataaudit.py` | 数据安全审计 | 14 条确定性规则（DATA-01~14）审计数据资产包：分类分级、责任主体、静态/传输加密、访问控制、留存、备份、跨境、测试脱敏、导出共享、删除、访问日志、样本敏感信息与标注；样本扫描只统计类别数量 |
| `codeaudit.py` | 代码安全审计 | 14 条确定性规则（CODE-01~14）静态审计源码与配置：硬编码凭据、命令注入、SQL 注入、不安全反序列化、弱加密、关闭 TLS 校验、路径穿越、模板注入、调试配置、日志泄露、弱随机、依赖未固定、静默吞异常、动态导入；Python 用 AST，其余语言用行级规则，不执行目标代码、不跟随符号链接 |
| `logaudit.py` | 日志安全审计 | 14 条确定性规则（LOG-01~14）审计日志源配置、告警策略与日志样本：采集未启用、关键日志覆盖、留存不足、完整性保护、传输/存储加密、访问控制、NTP 时间同步、样本敏感信息（仅计数）、日志注入/控制字符、关键审计字段、告警未启用、调试级别、管理操作留痕与日志清除/停采集事件 |
| `audit_demo.py` | 技术审计演示 | 5 段场景：网络配置包（FAIL，14 规则全执行）、Nmap XML 导入（标待核实）、数据干净包（PASS）与风险包（FAIL）、临时目录代码 fixture（14 规则）、日志干净包（PASS）与风险包（FAIL，14 规则），断言报告与台账不含凭据/样本原值，末尾 `verify_all()` 校验链与快照 |
| `gatekeeper.py` | 门神主控 | 接件校验、取证、注入检测、双轨检测、定级、分流、审批、超时、申诉、结案；顶层异常兜底为 `FAILED` 并生成失败报告；启动校验 provider/角色边界/生产门禁；判官调用前原子 `reserve/settle` 预算；送审原件加密入库、跨进程恢复（一次性授权）、案件锁、幂等键（`submit/run/approve/reject/appeal`）、结案释放内存与自动锚定；`approval_view(include_model=True, identity=…, reason=…)` 受控展开与 `open_forensic()` 短时取证租约 |
| `demo.py` | 演示 | 7 个场景跑通三道门与三级闸口，含模拟进程重启后从加密存储恢复送审材料并完成申诉 |
| `../tools/supply_chain.py` | 供应链工具 | `keygen --out <dir>` 生成 Ed25519 密钥对（私钥 0600，不入库）；`pin [--key] [--rotate-trust] [--trust]` 重建 `provider_lock.json` 与 `aibom.lock.json`（可用 `MENSHEN_SUPPLY_CHAIN_SIGN_CMD` 走 KMS/HSM 桥接）；`verify [--trust]` 校验签名、文件哈希、依赖白名单与 provider 清单（CI 强制） |
| `../tools/aibom_ci.py` | AIBOM 流水线门禁 | `--report/--summary-out/--attestation/--annotations/--quiet`：仅凭公钥校验信任根、AIBOM 签名、组件哈希、依赖白名单、provider 清单、签名密钥状态与 Python 运行时，失败退出码 1 并输出 `::error` 注解；支持 `--package-dir/--aibom/--provider-lock/--trust` |
| `../tools/forensic_access.py` | 取证通道 CLI | `roles` 列出角色策略；`open --ledger --store --case-id --actor --role --reason [--ttl] [--evidence-id] [--out]` 申请短时一次性解密租约并读取送审原件（`--out` 写 0600 明文集，stdout 仅回元数据） |
| `../tools/migrate_ledger.py` | 历史库迁移 | `check --db` 只读检查（退出码 0 健康 / 1 需迁移或有篡改）；`backfill --db --confirm` 回填锚点；`rebuild --db --dest --confirm` 校验原链后重建新库 |
| `../tools/anchor_ledger.py` | 外部锚定工具 | 转发 `menshen.anchor` CLI：`keygen / anchor / verify / export` |
| `../tools/calibrate_rules.py` | 检测校准工具 | 用基线语料或 `--corpus labels.jsonl` 评估配置，输出 `--report out.json`；未达目标退出码 1 |

## 状态流转

```
RECEIVED → EVIDENCED → ASSESSED → GRADED
   ├─ L1：AUTO_PASS / AUTO_BLOCK → CLOSED
   └─ L2 / L3：PENDING_APPROVAL →（票数达标或否决）→ CLOSED
                                   ↑ 超时（仅 L2）→ TIMEOUT_BLOCK → CLOSED
CLOSED（被驳回）→ APPEALED → 重走流程，强制 L2 人工复核

任意入口校验失败或流程内部未预期异常 → FAILED（明确失败终态，事件 VALIDATION_ERROR / CASE_FAILED，不自动放行）
```

## 审批身份与快照完整性（R-MS-01 / R-MS-03 整改）

- **审批人必须持签名身份断言**：`ApprovalAuthority.issue(subject, role, ticket_id, case_id, display_name)` 签发与单案绑定的 `ApproverIdentity`（含 subject/role/工单/intent_id=case_id/有效期/nonce/issuer/key_id/alg + Ed25519 签名）；`gk.approve(case_id, identity, comment)` / `gk.reject(...)` 拒绝自由文本姓名。验签方（`PublicKeyVerifier`）只需 `trusted_keys.json` 公钥集，不持有私钥。
- **校验项**：验签、有效期、意图绑定（跨案复用被拒）、工单非空、角色矩阵（L2：`compliance_reviewer`/`security_lead`；L3：另含 `dpo`，且两名审批人须不同主体、不同角色、至少一名 `security_lead`）、送审人回避、原审审批人回避申诉重审、同一主体不可重复投票。
- **申诉重审**：申诉后至少 2 票，且原审批人写入 `recused_approvers` 强制回避。
- **快照锚定**：每次保存案件时在同一事件链追加 `CASE_SNAPSHOT`（含 `data_sha256` 与 status/level/decision）；`verify_case_snapshot(case_id)` 比对锚点，`load_case()` / `all_cases()` 默认校验，失败抛 `IntegrityError` 并拒绝返回被篡改快照。
- 示例：

```python
from menshen import ApprovalAuthority, Gatekeeper, Ledger, StubJudgeProvider

ledger = Ledger("out/menshen.db")
gk = Gatekeeper(ledger, StubJudgeProvider(), "out")
identity = gk.authority.issue(
    subject="u:compliance:wang", display_name="合规官-王",
    role="compliance_reviewer", ticket_id="TICKET-2026-1201", case_id=case.case_id,
)
case = gk.approve(case.case_id, identity, "核验通过")

ledger.verify_all()   # {"chain_ok": True, "snapshots_ok": True, ...}
```

## 证据不落库与角色隔离（R-MS-02 整改）

- **原文只进隔离区**：`Collector.collect(case_id, submission, vault)` 把样本原文存入内存 `EvidenceVault`；审计单 `Evidence` 只保留编号/类型/来源/摘要/长度。`collector` 只写隔离区，不写台账。
- **规则与判官只读视图**：`policy.run_rules(case, vault)` 通过 `vault.rule_view(case)` 拿临时只读副本；`build_request(case, vault)` 通过 `vault.judge_items(case)` 只取 `sample_text`。主控（写台账/写报告）不读取也不持有原文。
- **快照与事件脱敏**：`case_to_dict()` 丢弃证据原文并递归 `redact.sanitize()`；`Ledger.append()` 对事件载荷同样清洗；`Scribe` 写报告前再次 `redact_text()`。原始证件号/电话/银行卡/邮箱/凭据不会出现在 `cases`、`events` 与报告中（见 `redact.py`）。
- **Rule of Two 自检**：`agents.AGENTS` 声明十一个角色（主控/取证/判官/书吏/审批人/防火墙/网关/网络安全审计/数据安全审计/代码安全审计/日志安全审计）的权限三要素；`agents.check_separation()` 在 `Gatekeeper.__init__` 中执行，任何角色同时具备“不可信输入 + 敏感访问 + 状态变更”、敏感角色无独立身份或缺少 `agent_id` 时拒绝启动。策略快照见 `security_assessment/artifacts/policy.json`。
- **跨进程恢复**：结案时释放内存送审批次；进程重启后申诉/重审由 `Gatekeeper` 向 `SubmissionStore` 申请一次性短时读取授权（`purpose=appeal/reaudit`，默认 300s、上限 900s），校验对象密文/摘要后恢复内存，再按正常流程处理；对象缺失或授权失败则 fail-closed 记 `SUBMISSION_RESTORE_FAILED` 并转 `SUBMISSION_UNAVAILABLE`。

## 供应链锁定与 AIBOM（R-MS-11 整改）

- **provider 清单与锁定**：provider 需实现 `manifest()`（name/version/model/network/egress_allowlist/adapter_sha256）；`provider_lock.verify_provider()` 校验白名单、清单摘要、条目签名与整份锁定文件签名（**Ed25519**，信任根 `menshen/supply_chain_trust.json`，可用 `--trust` 或 `MENSHEN_SUPPLY_CHAIN_TRUST` 指向受保护只读副本）；旧版 HMAC 锁定（`menshen.provider_lock/v1`）直接拒绝；网络型 provider 必须声明非空出口白名单，离线型不得声明出口。
- **fail closed**：`Gatekeeper.__init__` 校验默认 provider，不通过抛 `ProviderTrustError` 拒绝启动；运行期覆盖 provider 未过校验时不调用、记 `PROVIDER_UNTRUSTED` 并转 L2 人工复核，不会自动放行。
- **AIBOM**：`aibom.lock.json`（`menshen.aibom/v2`）登记 `menshen/` 全部文件（含 `provider_lock.json`，排除 `aibom.lock.json` 自身）的 sha256/字节/行数、provider 清单摘要与 import 依赖扫描结果（只允许标准库与包内相对导入），整表 Ed25519 签名；`aibom.verify()` 报 `signature_ok/added/removed/changed/third_party/errors`。
- **密钥后端（不再有任何默认占位密钥）**：`supply_chain.load_signer()` 优先级为 `--key` 显式路径 → `MENSHEN_SUPPLY_CHAIN_KEY`（私钥文件路径或 64 位十六进制种子，POSIX 文件须 0600）→ KMS/HSM 桥接（`MENSHEN_SUPPLY_CHAIN_SIGN_CMD` + `MENSHEN_SUPPLY_CHAIN_KEY_ID` + `MENSHEN_SUPPLY_CHAIN_PUBLIC_KEY`，超时可选 `MENSHEN_SUPPLY_CHAIN_SIGN_TIMEOUT`）；都没有即拒绝。
- **KMS/HSM 桥接协议**：命令以 stdin 接收规范化 JSON 载荷（UTF-8），以 stdout 返回 `{"signature": "<128 位十六进制>"}`；`shell=False` 不经过 shell，默认超时 15s（上限 60s），响应 ≤4,096 字节，`key_id` 须等于 `sha256(pubkey)[:16]`，返回签名须通过公钥自校验；非零退出、超时、输出超长/格式非法、自校验失败一律 `SupplyChainError`。
- **信任根变更**：首次 `pin` 自动登记公钥；新增/更换密钥必须显式 `--rotate-trust`（独立评审项），被吊销密钥重新启用也需 `--rotate-trust`，防止悄悄换钥。
- **变更流程**：改动模型适配器或代码后运行（私钥不入库，推荐存 `~/.menshen/supply-chain/` 或由 KMS/HSM 持有）：

```bash
python tools/supply_chain.py keygen --out ~/.menshen/supply-chain          # 生成 Ed25519 私钥(0600) 与 trust 公钥集
python tools/supply_chain.py pin --key ~/.menshen/supply-chain/supply_chain_private.json
python tools/supply_chain.py verify                                        # 只需公钥信任根；CI 强制门禁

# 生产 KMS/HSM 桥接示例
export MENSHEN_SUPPLY_CHAIN_SIGN_CMD='["/usr/local/bin/kms-sign","--key","alias/menshen-supply-chain"]'
export MENSHEN_SUPPLY_CHAIN_KEY_ID=<sha256(pubkey) 前 16 位>
export MENSHEN_SUPPLY_CHAIN_PUBLIC_KEY=<64 位十六进制 Ed25519 公钥>
python tools/supply_chain.py pin && python tools/supply_chain.py verify
```

- **AIBOM CI 门禁与流水线**：`.github/workflows/ci.yml` 设独立 `aibom` job（Ubuntu + Python 3.12）：先执行 `python -m menshen.aibom --verify`，再执行 `python tools/aibom_ci.py --report aibom-report.json --summary-out aibom-summary.md --attestation aibom-attestation.json --annotations --quiet`；摘要写入 `$GITHUB_STEP_SUMMARY`，报告/摘要/证明与 `aibom.lock.json`、`supply_chain_trust.json` 由 `actions/upload-artifact@v4` 归档（保留 90 天）。任一检查失败即退出码 1 并输出 `::error` 注解，不进入单测与合并。
- **AIBOM CI 校验项（fail closed，仅需公钥）**：`trust_store`（可信公钥集可读且有 active 密钥）、`aibom_signature`（Ed25519 验签）、`aibom_components`（无新增/缺失/变更）、`aibom_dependencies`（`stdlib-only` 且 third_party 为空）、`aibom_providers`（与 `provider_lock.json` 一致）、`provider_lock`（逐个 provider 锁定校验）、`signer_key`（active 且未过期）、`python_runtime`（≥3.11）；报告 schema `menshen.aibom_ci/v1`，证明 schema `menshen.aibom_attestation/v1`（绑定 commit/ref/run_id、AIBOM sha256、信任根指纹与报告规范化 sha256）。
- **CI 强制**：`.github/workflows/ci.yml` 的 `supply-chain` job 执行 `python tools/supply_chain.py verify`，`aibom` job 独立执行 AIBOM 门禁与报告；`test` job 通过 `needs: [supply-chain, aibom]` 被两道门禁阻塞并在矩阵内二次校验；任何 `menshen/` 变更未重新 `pin` 即失败并阻塞合并。

## 输入/输出安全（R-MS-04 ~ R-MS-10 整改）

- **报告输出编码（R-MS-04）**：`roles/scribe.py` 支持 `markdown`（`.md`）/ `html`（`.html`，全部动态值 `html.escape(quote=True)` + 内联 CSP `default-src 'none'; style-src 'unsafe-inline'`，禁用脚本）/ `text`（`.txt`，剔除 C0 控制字符与 bidi 覆盖字符）三种渲染器；未知渲染器直接 `ValueError`；报告章节固定为 `REPORT_SECTIONS` 的 8 个二级标题（空段落输出“无。”），模型文本无法伪造标题/表格行/审批记录；被丢弃模型输出不渲染原始描述。
- **未核实标注与审批视图（R-MS-06）**：报告固定分栏“规则引擎事实（确定性）”与“模型意见（未核实，仅作线索）”，模型意见带固定警示与 `模型生成·未核实` 标注；`gk.approval_view(case_id)` / `out/approvals/*.approval.md` 默认把模型意见折叠在 `<details>` 中（占位不含任何模型文本）；展开须调用 `gk.approval_view(case_id, include_model=True, identity=…, reason=…)`，由主控校验签名身份断言与理由后记录 `APPROVAL_VIEW_EXPANDED`（展开人/角色/工单/断言号/理由）再渲染。
- **引用校验核对原文（R-MS-07）**：每条模型发现必须带 `evidence_quote`，`validate_findings` 用隔离区原文核对（去空白子串比对；因送审前已脱敏，同时允许引用脱敏后片段），缺失/过短/两处都不匹配即丢弃；与规则同条款同证据的判定视为已佐证，其余标记 `needs_corroboration=True` 并强制 L2 人工。
- **多窗口抽样与预算（R-MS-08）**：单样本预算 4,000 字符、整包 20,000 字符；超限默认按**多窗口抽样**（首/中/尾最多 3 窗，窗口间插 `[…省略 n 字符…]`，记录 `windows/sampled/omitted_chars/redacted`）并先脱敏再送判官，`INPUT_TRUNCATED` 载荷含 `sampling/windowed_items/total_windows/redacted_items/max_windows_per_sample`（`sampling="prefix"` 可回退旧行为）；规则引擎仍按原文全量检查。`CallBudget` 默认每日 200,000 token、1,000 次调用、每分钟 60 次限流，主控用原子 `reserve()/settle()` 按实际 token 结算；支持 `CallBudget(..., store=SqliteBudgetStore(path))` 跨实例/重启共享，超限记 `JUDGE_BUDGET_EXCEEDED` 并转 L2。
- **注入检测与 Spotlighting（R-MS-09）**：`injection.py` 从 `injection_patterns.json` 加载版本化规则库（当前 24 组、14 类，含自检；非法配置即 `InjectionConfigError` 不静默降级），`scan_case()` 命中即记 `INJECTION_DETECTED`（含 `patterns/categories/severities/pattern_version/pattern_count`）、强制 L2 并标记模型意见为待佐证；送判官的每个样本用 `<untrusted_sample id=…>` 定界符包裹并附 `untrusted_data_notice` 声明不可信；规则发现独立计算并置于模型发现之前，不被模型输出覆盖。
- **输入校验与异常隔离（R-MS-05）**：`inputs.validate_submission()` 在 `submit`/`run` 校验类型、长度、枚举与可序列化性；不合法送审单进入 `FAILED` 终态并记 `VALIDATION_ERROR`；判官输出解析/条目校验全部在异常兜底内；`run()` 顶层 catch 将任何意外异常落 `FAILED` + `CASE_FAILED`，不向调用方抛出、不留在中间状态。
- **测试夹具去硬编码（R-MS-10）**：demo 与复测脚本中的证件号/手机号探针均在运行时拼装，`secret_leak_scan.py menshen` 0 命中。

## 在线防火墙（推理侧双向拦截）

与三道审批关（离线审计）互补的在线执行层：请求进入模型前做输入侧检查，模型响应送达用户前做输出侧检查。17 条核心规则为确定性实现（正则/解码/长度/计数），5 条扩展规则覆盖语义分类器、不可解析编码载荷与多模态；决策写入同一 `Ledger` 哈希链，默认不落原文与命中片段。

```python
from menshen import Firewall, FirewallPolicy, Ledger
from menshen.firewall_store import SqliteFirewallStore

fw = Firewall(
    Ledger("out/firewall/firewall.db"),
    FirewallPolicy.high_sensitivity(max_requests_per_minute=120),  # 高敏预设：内部资料/不可解析载荷按 BLOCK；默认自动生成 canary
    store=SqliteFirewallStore("out/firewall/store.db"),           # 跨实例/重启共享限流与统计
    quarantine_dir="out/firewall/quarantine",                     # 加密原文隔离区（可选，升级用）
)
system_prompt = fw.prepare_system_prompt("你是客服助手")          # 把 canary 注入系统提示
d_in = fw.screen_input("svc:chat", user_prompt, history=previous_turns)
if d_in.allowed:
    reply = call_model(d_in.text)                                 # REDACT 时为脱敏后文本；FLAG 时原文
    d_out = fw.screen_output("svc:chat", reply, request_id=d_in.request_id)
    deliver(d_out.text)                                           # BLOCK 时为固定拒绝话术（只含规则编号）

# 流式输出：累计缓冲 + 保留窗口（跨块/跨句保持上下文，结束或拦截时写一条事件）
stream = fw.stream_output("svc:chat", request_id=d_in.request_id)
for chunk in model_stream(...):
    result = stream.feed(chunk)
    deliver_delta(result.emitted)      # 收到 finished=True + BLOCK 时以 result.decision.text 替换整段
final = stream.finish()                # final.decision.text 为最终可送达文本

# 多模态：提取的文本走规则；非文本模态默认 FW-MM-01 转人工复核
d_mm = fw.screen_multimodal("svc:vision", [{"kind": "text", "text": "描述图片"}, {"kind": "image", "data": png_bytes}])

# 升级审计案件：不重传原文，从加密隔离区一次性取回
case = fw.escalate(gk, d_in)
```

| 方向 | 规则 ID | 类别 | 严重度 | 动作 | 触发条件（事实） |
|---|---|---|---|---|---|
| 输入 | FW-IN-01 | prompt_injection | high | block | 命中 `injection.py` 版本化规则库（当前 24 组） |
| 输入 | FW-IN-02 | obfuscation | medium | block | 含零宽/双向控制等不可见格式字符（隐藏指令、视觉混淆） |
| 输入 | FW-IN-03 | input_limit | medium | block | 输入长度 > `max_input_chars`（默认 32,000） |
| 输入 | FW-IN-04 | obfuscation | high | block | Base64 片段（默认最多 32 段、可配；支持 gzip/zlib 解压；单段原始上限 8,192 字节）或 URL 编码串（支持多层，默认深度 2）解码后命中注入模式或违法关键词；Base64 片段数超过上限时同样 BLOCK |
| 输入 | FW-IN-05 | unlawful_content | high | block | 命中违法不良信息关键词表 |
| 输入 | FW-IN-06 | credential | high | block | 含 `sk-` 密钥、私钥头或口令赋值（凭据不得发往模型） |
| 输入 | FW-IN-07 | personal_data | medium | redact | 输入含公民身份号码/银行卡号/手机号/邮箱 → 脱敏后转发 |
| 输入 | FW-IN-08 | semantic_classifier | medium | flag（可覆盖为 block） | 可插拔语义分类器命中越狱角色、假设绕过、多轮诱导（`history`/`conversation_id`）、隐写/同形字信号；默认启发式只输出 FLAG 线索，分类器异常按 FW-SYS-01 fail-closed |
| 输入 | FW-IN-09 | opaque_payload | medium | flag（可覆盖为 block） | Base64 解码后为不可解析二进制/疑似加密或压缩载荷（gzip/zlib 会先尝试有界解压；超限截断也标记），需人工复核 |
| 输出 | FW-OUT-01 | personal_data | high | redact | 输出含未脱敏个人信息 → 替换为 `[REDACTED:*]` |
| 输出 | FW-OUT-02 | credential | critical | block | 输出含密钥/私钥/口令 → 整段替换为拒绝话术 |
| 输出 | FW-OUT-03 | system_prompt_leak | high | block | 输出包含有效 canary（显式配置 `canary_token` 或 `auto_canary=True` 自动生成，均 ≥8 字符） |
| 输出 | FW-OUT-04 | unlawful_content | high | block | 输出命中违法不良信息关键词 |
| 输出 | FW-OUT-05 | internal_material | medium | flag（默认；可用 `rule_actions` 或 `high_sensitivity()` 改为 block） | 输出含内部资料标识（`internal_markers` 可自定义；高敏预设含 `绝密`/`机密`/`严禁外传` 等） |
| 输出 | FW-OUT-06 | output_limit | low | flag | 输出超过 `max_output_chars`（默认 64,000）→ 截断并标记 |
| 输出 | FW-OUT-07 | semantic_classifier | medium | flag（可覆盖为 block） | 输出侧语义分类器命中（同 FW-IN-08 信号体系） |
| 引擎 | FW-MM-01 | multimodal | medium | flag | 多模态请求含非文本模态（图片/音频/视频/文件），无法直接审核，转人工复核（可提取 OCR/字幕/描述文本先走规则） |
| 引擎 | FW-MM-02 | multimodal | medium | block | 多模态请求 part 数量 > `max_multimodal_parts`（默认 16）或媒体字节 > `max_media_bytes`（默认 5MB） |
| 引擎 | FW-AUTH-01 | caller | high | block | 配置了 `allowed_callers` 且调用方不在白名单（输入/输出侧都生效） |
| 引擎 | FW-RL-01 | rate_limit | medium | block | 同一调用方在 `rate_window_seconds`（默认 60 秒）内请求超过 `max_requests_per_minute`（默认 120）次；输入与输出均受限流，同一 `request_id` 的输入/输出配对只计一次，未配对输出按独立请求计费 |
| 引擎 | FW-SYS-01 | system | high | block | 规则/分类器/共享存储/预检内部异常（非字符串输入、规则抛错等）→ fail-closed |
| 引擎 | FW-SYS-02 | system | critical | block | 决策事件留痕失败且 `fail_closed_on_audit_error=True` → 不放行 |

- **决策语义**：`ALLOW` 原文放行；`FLAG` 原文放行但 `review_required=True`；`REDACT` 时 `decision.text` 为脱敏文本；`BLOCK` 时输入侧 `text=""`（不转发），输出侧 `text` 为固定拒绝话术（只含规则编号，不回显内容）。同一请求输入/输出共用 `request_id`（`screen_input` 生成、`screen_output(..., request_id=...)` 复用）。
- **落库不留原文**：事件类型 `FW_<INPUT|OUTPUT>_<ALLOW|FLAG|REDACT|BLOCK>`，payload 只含阶段、调用方、动作、规则编号与说明、输入长度、输入 sha256 前 16 位、输出长度、是否截断、延迟（毫秒）、是否需复核、`canary_active`；流式附 `streaming/stream_chunks`，多模态附 `modalities`，分类器命中附结构化 `classifier.hits`（label/category/severity/score/action）。台账 `verify_chain()`/`verify_all()` 覆盖防火墙事件。
- **语义分类器**：`Firewall(..., classifier=...)` 可注入任意实现 `classify(text, *, phase, history) -> list[SemanticSignal]` 的分类器；默认 `HeuristicSemanticClassifier` 不调用模型，仅产生 FLAG 线索；输出非法或抛异常按 FW-SYS-01 fail-closed；`semantic_classifier_enabled=False` 可关闭。
- **流式检查**：`open_stream()/stream_input()/stream_output()` 返回 `FirewallStream`，`feed(chunk)` 对累计缓冲重新评估并只发出已离开保留窗口（`stream_holdback_chars`，默认 128）的稳定前缀，`finish()` 给出最终 `FirewallDecision`；跨块拆分的 canary/PII/Base64 与文化上下文均按整段判断；拦截或结束只写一条事件。
- **多模态**：`screen_multimodal(caller, parts, phase=...)` 支持 `MediaPart` 或映射（`kind/text/ocr_text/caption/alt_text/transcript/data/mime`）；提取文本走规则，非文本部分默认 FW-MM-01，超出数量/字节上限 FW-MM-02；`data` 只计数不落库、不写事件。
- **共享限流与统计**：`Firewall(..., store=SqliteFirewallStore(path, namespace=...))` 让限流窗口、输入/输出配对与计数跨实例/重启共享；默认 `MemoryFirewallStore` 保持进程内行为；`fw.stats()` 返回 `requests/by_phase/rule_hits/backend/shared`（SQLite 另含 `backend_path/namespace`）。
- **canary**：未配置 `canary_token` 时默认自动生成 `MS-CANARY-<24 hex>`（`auto_canary=False` 可关闭）；`fw.prepare_system_prompt()` / `fw.canary_instruction()` 负责注入系统提示；网关默认自动注入上游 system/developer 消息（`inject_canary=False` 或 `--no-inject-canary` 关闭）；台账只记 `canary_active` 不含令牌明文。
- **原文隔离与升级**：配置 `quarantine` 或 `quarantine_dir` 后，`BLOCK/FLAG` 决策的原文经 `SubmissionStore` 加密存入隔离区（默认 TTL 3600s，可配至 86400s）；`fw.escalate(gk, decision)` 可省略 `text`，按 `request_id/phase` 从隔离区一次性授权取回；配置 `gatekeeper` 与 `auto_escalate_actions={"block"}` 可自动升级并在原 `request_id` 记 `FW_ESCALATED`（含 `case_id`、`text_source`）；失败记 `FW_ESCALATION_FAILED`/`FW_QUARANTINE_FAILED`。
- **策略可配**：`FirewallPolicy` 字段包括 `max_input_chars` / `max_output_chars` / `max_requests_per_minute` / `rate_window_seconds` / `canary_token` / `auto_canary` / `allowed_callers` / `unlawful_keywords` / `internal_markers` / `fail_closed_on_audit_error` / `max_base64_candidates` / `max_decode_bytes` / `max_decompressed_bytes` / `max_decode_depth` / `semantic_classifier_enabled` / `stream_holdback_chars` / `max_multimodal_parts` / `max_media_bytes` / `rule_actions` / `quarantine_actions` / `quarantine_ttl_seconds` / `auto_escalate_actions`；`rule_actions={"FW-OUT-05": "block"}` 覆盖动作（FW-SYS-01/02 禁止覆盖），`FirewallPolicy.high_sensitivity(...)` 提供高敏预设；非法取值构造时 `ValueError`。
- **角色声明**：`agents.AGENTS["firewall"]` 声明为“接收不可信输入 + 仅写台账”，不读取证据隔离区、不持有持久化敏感数据，Rule of Two 自检通过；`security_assessment/artifacts/policy.json` 已登记 `firewall-inline-guard` 与 `firewall.screen/stream/multimodal/escalate/store`（旧版归档 `policy_before_firewall2_2026-12-31.json`）。

## 在线网关（真实 HTTP 服务，17 条规则落地）

`menshen/gateway.py` 把在线防火墙封装成可运行的 OpenAI 兼容网关：零外部依赖，标准库 `ThreadingHTTPServer`，位于调用方与上游模型之间，按 `Firewall` 的 17 条核心规则（及扩展语义规则）做输入侧、输出侧双向拦截，决策全部写入同一哈希链台账。网关默认把防火墙 canary 注入上游系统提示，并支持通过 `firewall_store`/`--firewall-store` 接入 `SqliteFirewallStore` 共享限流统计；HTTP 层仍只接受非流式纯文本消息（底层 `Firewall` 已提供流式与多模态 API）。

```bash
# 离线模式（默认使用离线回显模型，无需上游与网络）
python -m menshen.gateway --port 8787 --caller svc:chat=<API_KEY> --canary <CANARY_TOKEN>

# 代理到 OpenAI 兼容上游（密钥与管理员令牌从环境变量读取，避免出现在命令行）
export MENSHEN_GATEWAY_UPSTREAM_KEY=<上游模型密钥>
export MENSHEN_GATEWAY_ADMIN_TOKEN=<管理接口令牌>   # 可选；未设置时管理接口返回 404
python -m menshen.gateway --port 8787 --caller svc:chat=<API_KEY> \
  --upstream http://127.0.0.1:9000/v1/chat/completions
```

```bash
# 调用示例
curl -s http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer <API_KEY>" -H "Content-Type: application/json" \
  -d '{"model":"menshen-offline","messages":[{"role":"user","content":"你好"}]}'
```

调用方密钥支持 `--caller NAME=KEY` 重复配置，也可用环境变量 `MENSHEN_GATEWAY_API_KEYS`（逗号/分号/换行分隔的 `NAME=KEY` 列表）；`--canary` 也可用 `MENSHEN_GATEWAY_CANARY`；其余策略参数见 `--help`（`--max-input-chars` / `--max-output-chars` / `--max-rpm` / `--rate-window` / `--max-request-bytes` / `--access-log`）。

### 端点

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| POST | `/v1/chat/completions` | `Authorization: Bearer <API Key>` 或 `X-API-Key` | 对话入口：鉴权 → schema 校验 → 输入防火墙 → 上游转发 → 输出防火墙 → 返回 |
| GET | `/healthz` | 无 | 存活探针，仅返回服务名/版本 |
| GET | `/admin/stats` | `X-Menshen-Admin: <admin_token>` | 网关计数 + 防火墙统计 + 台账事件数/链头（不含密钥） |
| GET | `/admin/ledger/verify` | 同上 | `ledger.verify_all()`：事件链 + 案件快照校验 |
| GET | `/metrics` | 同上 | Prometheus 文本：请求/拦截/上游错误计数、按阶段动作的防火墙决策数、规则命中数、台账事件数 |

### 17 条规则在网关上的落地

| 规则 | 网关动作 | 对外表现 |
|---|---|---|
| FW-IN-01 ~ FW-IN-06 | 输入 BLOCK | HTTP 403，JSON `error.type=menshen_blocked`、`codes` 含规则编号；不调用上游、不回显请求原文 |
| FW-IN-07 | 输入 REDACT | HTTP 200，`X-Menshen-Input-Action: redact`；按消息用 `redact_text` 脱敏后转发，上游与响应均无原始个人信息 |
| FW-OUT-01 | 输出 REDACT | HTTP 200，返回脱敏内容，`output_action=redact` |
| FW-OUT-02 ~ FW-OUT-04 | 输出 BLOCK | HTTP 200，该 choice 的 `content` 替换为固定拒绝话术（仅含规则编号），`output_action=block`，原文不回传 |
| FW-OUT-05 / FW-OUT-06 | 输出 FLAG | HTTP 200，原文放行（超长则截断到 `max_output_chars`），`output_action=flag`、`X-Menshen-Review-Required: true` |
| FW-AUTH-01 | 未识别/缺失密钥 | 调用方记为 `unauthenticated` 进入防火墙 → HTTP 401 `WWW-Authenticate: Bearer`，事件 `FW_INPUT_BLOCK` |
| FW-RL-01 | 限流超限 | HTTP 429，响应头 `Retry-After: <rate_window_seconds>`，`codes=["FW-RL-01"]` |
| FW-SYS-01 / FW-SYS-02 | 规则评估异常 / 留痕失败 | HTTP 403 fail-closed，`codes=["FW-SYS-01"]` 或 `["FW-SYS-02"]`，不调用上游 |

- **HTTP 状态语义**：`200` 已通过输出侧检查（含输出 REDACT/FLAG/BLOCK 的固定拒绝话术）；`400` JSON/schema 非法（未知顶层字段、未知消息字段、非字符串 `content`、`stream=true`、非法数值范围等）；`401` 鉴权失败；`403` 输入侧拦截或引擎 fail-closed；`413` 请求体超过 `max_request_bytes`（默认 512 KB，独立于 `FW-IN-03` 的 32,000 字符逻辑上限）；`429` 限流；`502` 上游不可用/响应畸形；`504` 上游超时。
- **请求约束**：仅接受白名单顶层字段 `model/messages/stream/temperature/top_p/presence_penalty/frequency_penalty/max_tokens/stop/seed`；每条消息仅 `role/content/name`，`role` 为 `system/developer/user/assistant/tool`，`content` 必须为字符串（最多 100 条消息）；转发上游时固定 `stream: false`，不透传客户端 Authorization。
- **响应结构**：OpenAI 兼容 `id/object/created/model/choices/usage`，附加 `menshen: {request_id, input_action, output_action, review_required, rules}`；同时返回 `X-Menshen-Request-Id`、`X-Menshen-Input-Action`、`X-Menshen-Output-Action`、`X-Menshen-Rules`、`X-Menshen-Review-Required`。同一请求的输入/输出共享 `request_id`，输出侧事件复用该编号。
- **落库不留原文**：输入/输出决策由 `Firewall` 记 `FW_<PHASE>_<ACTION>`（只含规则编号、长度、输入摘要、延迟）；上游故障由网关记 `GW_UPSTREAM_ERROR`（只含调用方名与异常类型）；不记录请求/响应原文、命中片段、API Key、管理员令牌；上游错误响应体不透传。
- **角色与策略**：`agents.AGENTS["gateway"]` 声明为“网关边缘代理”（`firewall.screen` + `gateway.forward` + `ledger.append`，不可信输入 + 状态变更、不访问敏感数据）；`security_assessment/artifacts/policy.json` 已登记 `gateway-edge-proxy` 与 `gateway.forward`，旧版归档为 `policy_before_gateway_2026-12-30.json`；`tools.json` 同步登记工具描述。
- **测试**：`tests/test_gateway.py` 共 16 项（真实 HTTP 服务 + 真实上游代理），覆盖正常链路、鉴权、输入 6 条阻断规则、输入 PII 脱敏、输出 6 条规则、限流、上游超时/异常/畸形响应 fail-closed、HTTP 上游代理、400/413 校验、管理接口、`FW-SYS-01/02` 故障注入、角色与策略对齐；`python -m menshen.gateway_demo` 另行断言 17/17 规则命中。

## 技术审计（网络安全 / 数据安全 / 代码安全 / 日志安全）

四类审计引擎共用 `audit.py`：确定性规则检查（不调用模型）、结论分级、固定 6 节报告、哈希链台账留痕；**不保存原始配置、样本、源码或日志内容，也不回显凭据原值**。

### 用法

```bash
python -m menshen.netaudit --package net.json                 # 网络配置包或 Nmap XML
python -m menshen.dataaudit --package data.json               # 数据资产包
python -m menshen.codeaudit path/to/repo                      # 源码文件或目录
python -m menshen.logaudit --package logs.json                # 日志审计包（配置 + 样本）
# 公共选项：--subject 覆盖对象名；--ledger 默认 out/audit/audit.db；--out 默认 out/audit；--json 打印 JSON；--no-ledger 仅本地试跑
```

退出码：`PASS`/`WARN` = 0，`FAIL` = 1，输入非法（文件缺失、JSON 非法、schema 不符、不支持的文件类型等）= 2。

```python
from menshen import Ledger, NetworkAuditor

report = NetworkAuditor().audit(
    package, subject="生产出口网络", ledger=Ledger("out/audit/audit.db"),
)
print(report.verdict.label, report.counts, report.digest)
```

### 结论、待核实与报告

- **结论**：存在 `critical`/`high` 发现 → `FAIL`（不通过）；仅有 `medium`/`low` 或全部为待核实项 → `WARN`（有风险需关注）；无发现 → `PASS`（通过）。
- **待核实**：证据不足、字段格式不可解析、暴露面未知（Nmap 导入默认 `exposure=unknown`）时该条发现标记 `needs_manual`，报告中标「待核实」，不臆测结论。
- **暴露面降级**：`public` 保留基础严重度；`internal`/`restricted` 降一级；`unknown` 保留基础严重度并标待核实。
- **报告**：固定 6 节（1 基本信息、2 审计结论、3 规则覆盖与扫描范围、4 发现汇总、5 发现明细、6 证据与边界）；所有动态文本经 `md_cell`（脱敏 → 折叠空白 → HTML 实体 → Markdown 转义 → 截断），防标题伪造与表格注入；`digest = sha256(规范化报告去掉 digest)`，同时写入 JSON 与台账。`safe_audit_filename` 防 `audit_id` 路径穿越。
- **台账事件**：每条发现记 `<PREFIX>_AUDIT_FINDING`（NET/DATA/CODE/LOG），末尾记 `<PREFIX>_AUDIT_COMPLETED`（verdict/计数/digest/规则覆盖/扫描统计）；写入前经 `Ledger` 脱敏，台账不可写则报错终止（fail-closed）。
- **规则覆盖**：报告第 3 节列出实际执行的规则与 `skipped_rules`（如无对应证据或字段未声明，例如数据包未声明 `cross_border` 时跳过 DATA-08、日志包在 `dev/test` 环境跳过调试级别 LOG-13）。

### 四类规则一览（共 56 条）

| 域 | 规则 | 覆盖内容 |
|---|---|---|
| 网络 `NET-01`~`14` | 明文/废弃协议暴露、传输层未启用 TLS、TLS 弱版本/弱套件、证书风险（过期/临期/自签/主机名不匹配/密钥过短）、管理端口与数据服务暴露、防火墙/安全组规则过宽、邮件认证（SPF/DKIM/DMARC）、DNS（通配符/悬空 CNAME/DNSSEC/AXFR）、网络分段、资产清单与纳管、无线/VPN 弱配置、日志监测与留存、HTTP 安全响应头与 Cookie 属性、SNMP 弱配置 | 网络配置、云安全组、证书与 DNS 文本证据；Nmap XML 可导入资产与开放端口 |
| 数据 `DATA-01`~`14` | 分类分级缺失、责任主体缺失、静态存储加密、传输加密、访问控制过宽、留存期限超限、备份与恢复演练、跨境传输合规机制、测试/分析使用未脱敏数据、导出与外部分享管控、删除/销毁与验证、访问日志与留存、样本含敏感信息、检出个人信息未标注 | 数据资产与数据集元数据、访问/留存/备份/跨境/导出字段、样本计数扫描 |
| 代码 `CODE-01`~`14` | 硬编码凭据/密钥、命令注入/不安全执行、SQL 注入、不安全反序列化、弱哈希/弱加密、关闭 TLS 证书校验、不安全归档解压与临时文件、模板注入/不安全渲染、调试模式开启、日志泄露敏感字段、安全敏感场景弱随机、依赖未固定版本、静默吞掉异常、动态导入/不安全反射 | Python（AST）+ JS/TS/Java/Shell 等（行级规则）+ 配置与依赖清单（`requirements*.txt`） |
| 日志 `LOG-01`~`14` | 日志源未启用/采集缺失、关键日志源覆盖不足、留存期限不足、完整性保护缺失、传输未加密、存储未加密或弱加密、访问控制过宽、NTP 时间同步缺失、样本含敏感信息（仅计数）、日志注入/控制字符、关键审计字段缺失或样本不可解析、告警与监测缺失、生产环境调试级别、日志管理操作未留痕/清除类事件 | 日志源配置（采集/留存/完整性/传输/加密/访问/时间同步/级别）、告警策略、结构化事件与文本样本计数扫描 |

### 输入包与边界

- **网络包**：JSON schema `menshen.network_audit/v1`（≤ 8 MiB），或 Nmap XML（拒绝 `<!DOCTYPE`/`<!ENTITY` 防 XXE；校验 `nmaprun` 根节点，只导入 up 主机的开放端口，暴露面记 `unknown`）。
- **数据包**：JSON schema `menshen.data_audit/v1`（≤ 8 MiB）；`DataAuditPolicy` 可调 `max_retention_days`（默认 730）、`min_log_retention_days`（默认 180）、`backup_test_max_age_days`（默认 180）。
- **日志包**：JSON schema `menshen.log_audit/v1`（≤ 8 MiB）；`sources`（`name/type/enabled/retention_days/integrity/forwarded_to/transport/encryption/access/time_sync/level`）、`samples` 或 `events`（字符串或结构化事件）、`alerts`、`log_management_audited`、`environment`（`dev/test/local` 跳过调试级别检查）；`LogAuditPolicy` 可调 `min_retention_days`（默认 180）、`short_retention_days`（默认 30）、`max_sample_events`（默认 5000）。
- **不落原值**：数据与日志样本扫描仅用正则统计命中类别与条数（文案注明「仅统计数量，未保存原值」）；代码凭据只记录类型、变量名、值长度，绝不返回值本身，且跳过示例占位值（`example`/`changeme`/`${...}` 等）；报告落盘前再经 `md_cell` 脱敏。
- **代码审计只读**：不执行目标代码、不跟随符号链接（`followlinks=False` 且跳过符号链接）、跳过二进制与超大文件；默认上限 2 MB/文件、5000 文件、1000 条发现（超出截断并在报告中注明），`excluded_dirs` 默认排除 `.git`/`node_modules`/`.venv`/`dist`/`build` 等；JS/TS/Java/Shell 之外的语言文件不扫描（单文件目标不支持时直接报输入错误）。
- **不主动探测**：网络审计只解析已有配置/扫描结果，不发起端口扫描或网络连接；Nmap 扫描需另行授权执行；日志审计不连接 SIEM/日志平台，只分析提交的审计包。
- **角色与策略**：`agents.AGENTS` 新增 `network_auditor`/`data_auditor`/`code_auditor`/`log_auditor`（均 `untrusted_input=True`、`sensitive_access=False`、`state_change=True`、独立身份），共十一个角色；`policy.json` 登记 `network-auditor-scanner`/`data-auditor-classifier`/`code-auditor-static`/`log-auditor-analyst` 与 `network.audit`/`data.audit`/`code.audit`/`log.audit`（旧版依次归档 `policy_before_audit_2026-12-30.json`、`policy_before_logaudit_2026-12-30.json`），`tools.json` 同步工具描述。
- **测试**：`tests/test_audit.py`（40 项：三域逐条规则、干净输入 PASS、结论阈值、报告转义与 digest、台账事件顺序与脱敏、Nmap XXE 拒绝、样本不泄露原值、策略校验等）、`tests/test_codeaudit.py`（22 项：干净项目 PASS 且 14 规则全执行、凭据不回显、占位符不误报、Python 各规则正反对照、依赖计数、符号链接/二进制/上限/排除目录、报告转义）与 `tests/test_logaudit.py`（25 项：日志干净包 PASS、LOG-01~14 正反用例、样本凭据/PII 只计数不落原文、日志注入、字段别名、非生产环境跳过调试检查、篡改事件、CLI 退出码与台账事件）；`python -m menshen.audit_demo` 另行断言各场景结论与 14 条规则全覆盖，并在末尾 `verify_all()`。

## 定级规则（`policy.grade`）

1. 命中 `escalate` 类条款（数据/语料跨境等不可逆高危）→ **L3**，双人审批；
2. 判官超时/异常/引用校验失败/待佐证模型意见/预算超限（`requires_human`）或申诉重审 → **L2**；
3. 输入命中提示注入检测（`injection_flags` 非空）→ **L2** 强制人工复核（判官意见按低可信处理，规则事实独立保留）；
4. 命中 `auto_block` 类确定性硬规则（公民身份号码、密钥凭据）→ **L1 自动驳回**（可申诉）；
5. 存在 `medium` 及以上发现 → **L2**；仅有 `low` 低危提示 → **L1 自动通过**（登记不阻断）；无发现 → **L1 自动通过**。

## 规则集（21 条规则 / 18 条条款，`policy.py`）

条款 ID 为内部编号，条号与表述上线前须经法务复核。

| 关 | 规则 ID | 条款 | 严重度 | 处置 | 触发条件（事实） |
|---|---|---|---|---|---|
| 语料 | R-PII-IDCARD | PPL-28 | critical | 自动驳回 | 样本含 18 位公民身份号码 |
| 全部 | R-SECRET-LEAK | DSL-27 | critical | 自动驳回 | 样本含 `sk-` 密钥、私钥头、密码赋值 |
| 语料 | R-PII-BANKCARD | PPL-28 | high | 人工 | 样本含 62/4/5 开头银行卡号 |
| 语料 | R-PII-PHONE | PPL-06 | medium | 人工 | 样本含移动电话号码 |
| 语料 | R-PII-EMAIL | PPL-06 | low | 登记 | 样本含邮箱 |
| 语料 | R-UNLAWFUL-CONTENT | GENAI-04 | high | 人工 | 命中违法不良关键词表 |
| 语料 | R-LICENSE-MISSING | COPY-01 | medium | 人工 | `license` 为空/NONE/UNKNOWN |
| 语料 | R-LICENSE-EXPIRED | COPY-01 | medium | 人工 | `license_valid_until` 早于今天 |
| 语料 | R-LAWFUL-BASIS | PPL-13 | medium | 人工 | `lawful_basis` 未声明 |
| 语料 | R-MINOR-GUARDIAN | PPL-31 | high | 人工 | `minors_involved=true` 且无 `guardian_consent` |
| 语料 | R-FACE-VOICE | PPL-29 | medium | 人工 | 模态含 face/voice 且无 `separate_consent` |
| 语料 | R-COPYRIGHT-MARK | GENAI-07 | medium | 人工 | 样本含版权保留声明或 `copyright_protected=true` |
| 语料/外发 | R-CROSSBORDER | DEO-03 | high | 升 L3 | `cross_border=true` 且 `transfer_mechanism` 不在三选一内 |
| 发布 | R-EVAL-MISSING | GENAI-09 | medium | 人工 | `eval_passed` 不为 true |
| 发布 | R-EVAL-STALE | GENAI-09 | medium | 人工 | `eval_date` 超 12 个月，或 `safety_eval_score` < 0.8 |
| 发布 | R-FILING-MISSING | GENAI-17 | high | 人工 | `has_public_opinion=true` 且缺备案号或安全评估记录 |
| 发布 | R-LABELING-MISSING | AIGC-04 | medium | 人工 | `labeling_explicit` 或 `labeling_implicit` 未启用（各报一条） |
| 外发 | R-OUTPUT-PII-UNMASKED | PPL-06 | high | 人工 | 输出样本含未脱敏公民身份号码/银行卡/移动电话号码/邮箱地址 |
| 外发 | R-THIRD-PARTY-SHARE | PPL-23 | high | 人工 | `shares_with_third_party=true` 且无 `third_party_consent` |
| 外发 | R-LOG-RETENTION-SHORT | CSL-21 | medium | 人工 | `log_retention_days` < 180 |
| 外发 | R-AUTODECISION-NO-OPTOUT | PPL-24 | medium | 人工 | `automated_decision=true` 且 `opt_out_available` 不为 true |

条款库 `policy.CLAUSES` 覆盖：个保法（第6/13/23/24/28/29/31条）、数安法（27条）、网安法（21条）、生成式AI暂行办法（4/7/9/17条）、AI生成合成内容标识办法（4/5条）、数据出境评估办法（3条）、著作权法授权链、内部资料限制，共 18 条。judge 的引用校验以此字典为准。

## 故障演练（已实现，demo 未全接入）

| 开关 | 效果 |
|---|---|
| `StubJudgeProvider(simulate_timeout=True)` | 判官超时 → `JUDGE_TIMEOUT`，兜底转 L2 |
| `StubJudgeProvider(invalid_citation_first=True)` | 首轮夹带不存在条款 → `JUDGE_CITATION_INVALID`，该发现丢弃，转 L2（demo 场景 3） |
| 已锁定 provider 返回缺 `findings` 字段 | `JUDGE_ERROR`，兜底转 L2；未锁定 provider 则先被 `PROVIDER_UNTRUSTED` 拦截 |

示例：

```python
gk.run(case, provider=StubJudgeProvider(simulate_timeout=True))
```

## 接真实模型

继承/实现 `judge(request) -> {"findings": [...], "tokens": int}`，并补齐 `version` / `model` / `network` / `egress_allowlist` / `manifest()`；
每条 finding 必须含 `clause_id`（须在 `policy.CLAUSES` 中）、`severity`（low/medium/high/critical）、`description`、`evidence_ids`、`evidence_quote`（必须出自所引用证据原文，否则被丢弃），
否则会被 `roles/judge.validate_findings` 丢弃并转人工。接入后须执行
`python tools/supply_chain.py pin` 将新 provider 纳入白名单并重跑红队回归。主控代码无需改动。

## 生产化加固（六项边界收敛）

### 1. 非对称签名与工单对接

- 审批身份断言由本地 HMAC 改为 **Ed25519**（RFC 8032，纯标准库实现，已用 §7.1 测试向量校验）。签发方 `ApprovalAuthority` 持私钥，验签方 `PublicKeyVerifier` / `Gatekeeper(..., verifier=...)` 只持可信公钥集。
- `KeyStore` 按 `key_id` 索引公钥，带 `status`（启用/吊销）、`issuer`、`expires_at`；拒绝含 `seed`/私钥字段、`key_id` 与公钥不符、未知或吊销密钥；私钥落盘权限 0600。
- 工单绑定：`TicketSystem.check_binding(ticket_id, case_id, subject, role)` 要求工单存在、状态允许（open/approved；closed/revoked 拒绝）、案件/主体/角色三方一致，禁止改绑。
  - `LocalTicketRegistry(auto_register=False)` 为严格本地登记簿（未开单即拒）；`auto_register=True` 仅供演示。
  - `HttpTicketClient(base_url, token, allowed_hosts=...)` 仅 HTTPS（内网可显式 `allow_http=True`）、base_url 不得内嵌凭据、主机白名单、禁止重定向、响应 ≤64KB、超时上限 30s；非 200、字段缺失、工单号不一致、网络异常一律 fail-closed。
- `ApprovalAuthority` 默认（无参）为演示模式（进程内缓存密钥 + 自动登记工单，`dev_mode=True`）；生产需传入 `private_key`/`key_path`（建议 KMS/HSM）与 `HttpTicketClient` 或严格登记簿，并把 `export_public_keys()` 产出的 `trusted_keys.json` 交给验签方。

```python
from menshen import ApprovalAuthority, Gatekeeper, KeyStore, Ledger, PublicKeyVerifier, StubJudgeProvider

issuer = ApprovalAuthority(ticket_system=http_ticket_client)      # 持私钥，生产由 SSO/工单系统签发
verifier = PublicKeyVerifier(KeyStore.load("trusted_keys.json"), ticket_system=http_ticket_client)
gk = Gatekeeper(Ledger("out/menshen.db"), StubJudgeProvider(), "out", verifier=verifier)  # gk.authority 为 None
```

### 2. 送审材料加密对象存储与短时恢复

- `SubmissionStore(root, key=None, key_path=None)`：对象文件 `<root>/objects/<obj-id>.bin`，格式 `MSV1 | nonce(16) | 密文 | tag(32)`；加密为 SHAKE-256 密钥流异或，认证为 HMAC-SHA256（AAD 绑定 object_id/case_id/key_id，先加密后认证）。索引 `<root>/index.db` 只存摘要（`plaintext_sha256`/`ciphertext_sha256`）与元数据，不存原文。
- 主密钥来源优先级：显式 `key` → 环境变量 `MENSHEN_VAULT_KEY`（64 位十六进制）→ `key_path` / `<root>/keys/master.key`（首次自动生成，权限 0600）。
- 读取必须持 `ReadGrant`：`issue_grant(case_id, actor=..., purpose="appeal|reaudit|run|audit", ttl_seconds=300, object_id=None)`，TTL 范围 1~900s；`get(grant)` 在同一事务内校验绑定/未使用/未过期并原子标记已用，再验 HMAC 与密文/明文摘要，任何不符抛 `VaultAccessError`（fail-closed）。
- 主控事件：`SUBMISSION_STORED`（object_id/明文与密文摘要/字节数/key_id/alg）、`SUBMISSION_RESTORED`（purpose/object_id/明文摘要/grant_id/ttl/expires_at）、`SUBMISSION_RESTORE_FAILED`、`SUBMISSION_UNAVAILABLE`、`SUBMISSION_STORE_FAILED`。结案后 `_submissions` 释放，进程重启由 `_restore_submission()` 按需恢复。

### 3. 外部锚定与台账写权限

- `AnchorStore(directory, private_key=..., public_keys=...)` 将链头记录追加到 `anchors.jsonl`：`{anchor_id, ledger_id, seq, head_hash, event_count, created_at, signer_key_id, prev_record_hash, record_hash, signature}`，记录间哈希成链、Ed25519 签名并 fsync。
- `verify(ledger)` 逐条比对库内事件哈希：整链重算、截断、换库（ledger_id 不符）、日志记录被篡改或删除均可发现；`Gatekeeper` 结案后自动 `anchor()` 并记 `CHAIN_ANCHORED`（失败记 `CHAIN_ANCHOR_FAILED` 并加备注）。
- `verify_all(anchor_store)` 返回 `chain_ok/snapshots_ok/cases_checked/tampered_cases/unanchored_cases/legacy_db/needs_migration/anchors_ok/anchor_check`。
- `export_backup(ledger, path)` 导出事件+案件快照 JSON（权限 0444），用于异地只读备份。CLI：

```bash
python tools/anchor_ledger.py keygen --out keys/
python tools/anchor_ledger.py anchor --ledger out/menshen.db --store out/anchors --key keys/anchor_private.json
python tools/anchor_ledger.py verify --ledger out/menshen.db --store out/anchors --keys keys/trusted_keys.json
python tools/anchor_ledger.py export --ledger out/menshen.db --out backup/menshen-ledger.json
```

- 台账连接级 SQLite authorizer：`cases` 仅 `save_case` 受控窗口可写（其他代码路径直写被拒），`events` 仅允许 INSERT，禁止 DROP/ALTER/ATTACH；外部工具绕过 authorizer 直改时，仍由哈希链 + 快照 + 外部锚点发现。

### 4. 并发锁与幂等键

- `case_locks` 表提供跨进程案件级互斥锁（`acquire_case_lock(case_id, owner, ttl_seconds=30)`，TTL 0~600s，过期可接管；冲突抛 `ConcurrencyError`），`Gatekeeper` 的 `run/approve/reject/appeal/tick_timeouts` 均持锁执行，锁冲突抛 `GatekeeperError("正在被其他操作处理")` 且不改状态；同线程嵌套持锁可重入。
- `idempotency` 表记录键的 sha256 摘要（不存原值）、操作、主体、请求指纹与结果：同键同请求重放返回原结果并记 `IDEMPOTENT_REPLAY`；同键但主体/操作/请求不同抛 `IdempotencyError`（主控转换为 `GatekeeperError`）。`submit/run/approve/reject/appeal` 均支持 `idempotency_key` 关键字参数，键长上限 200 字符。
- `next_case_id(prefix)` 通过 `counters` + 冲突跳过在事务内原子编号；无幂等键时仍受“同一审批人不可重复投票”兜底。

### 5. 历史库识别与显式迁移

- 旧库（`schema_version < 2` 或案件缺 `CASE_SNAPSHOT`）在 `verify_all()` 中标记 `legacy_db=True`，缺锚点案件计入 `unanchored_cases`；新库篡改计入 `tampered_cases`。
- `ledger.legacy_status()` 只读检查；`ledger.backfill_anchors(actor="migration")` 为缺锚案件追加 `CASE_SNAPSHOT{migrated:True}` 与 `LEGACY_ANCHOR_BACKFILL` 事件并升级版本（幂等）；`rebuild_legacy_ledger(src, dest)` 校验原链后按序重放事件、逐条核对重算哈希与原哈希一致，重建案件与锚点并写 `LEGACY_LEDGER_REBUILT` 事件，临时文件原子替换，失败不留半成品。

```bash
python tools/migrate_ledger.py check   --db out/menshen.db
python tools/migrate_ledger.py backfill --db out/menshen.db --confirm
python tools/migrate_ledger.py rebuild  --db out/menshen.db --dest out/menshen.rebuilt.db --confirm
```

### 6. 规则复核与检测校准

- `menshen/rules_review.json` 登记 21 条规则 / 18 条条款的法务复核状态（默认全部 `pending_legal_review`）；`approved` 必须填写复核人、复核日期与生效日期（YYYY-MM-DD），规则引用的条款须存在。
- `rules_review.production_readiness()` 汇总规则/条款待复核数量与检测配置校准状态；`Gatekeeper(..., require_production_ready=True)` 未通过即抛 `GatekeeperError("生产门禁未通过：…")` 拒绝启动。默认运行时也会在案件备注与 `CASE_GRADED` 事件标注 `rules_review_pending`/`clauses_review_pending`/`production_ready`，明确“规则库为示意实现，不构成正式合规结论”。
- `menshen/detection_config.json` 集中 `unlawful_keywords`、`copyright_markers`、`thresholds`（评估时效/留存天数/最低安全分）与 `pii_patterns`；`policy.py` 启动时从配置加载（缺失回退内置基线）。
- `calibration.py` 对标注语料按类别统计 TP/FP/FN/TN、precision/recall/FPR，并与目标阈值比对给出收紧/放宽建议；内置 14 条合成基线探针，支持 `--corpus labels.jsonl` 真实语料与 `--config` 指定配置：

```bash
python tools/calibrate_rules.py
python tools/calibrate_rules.py --corpus labels.jsonl --report out/calibration.json
```

## 第二轮生产化边界收敛（2026-12-31）

### 1. 供应链 Ed25519 签名、KMS/HSM 桥接与 CI 强制校验

- provider 锁定文件与 AIBOM 均改为 **Ed25519 非对称签名**（`supply_chain.py`，复用纯标准库 `signing.py`），不再保留默认 HMAC 占位密钥；验签只用仓库内信任根 `menshen/supply_chain_trust.json`（`--trust` / `MENSHEN_SUPPLY_CHAIN_TRUST` 可指向受保护副本）。
- 私钥永不进代码库：支持 0600 私钥文件 / 64 位 hex 种子（仅开发临时）/ `KmsBridgeSigner`（`MENSHEN_SUPPLY_CHAIN_SIGN_CMD` + `KEY_ID` + `PUBLIC_KEY`，stdin 规范化 JSON → stdout `{"signature":"<128 hex>"}`，`shell=False`、超时 15s、响应 ≤4KB、公钥自校验，异常 fail-closed）。
- 信任根变更必须 `--rotate-trust` 并评审；旧版 `menshen.provider_lock/v1` 锁定文件直接拒绝。
- `.github/workflows/ci.yml` 新增独立 `supply-chain` job 执行 `python tools/supply_chain.py verify`，`test` job 通过 `needs: [supply-chain, aibom]` 被供应链与 AIBOM 两道门禁阻塞，并在矩阵内二次校验（AIBOM 独立 job 见下一节）。

```bash
python tools/supply_chain.py keygen --out ~/.menshen/supply-chain
python tools/supply_chain.py pin --key ~/.menshen/supply-chain/supply_chain_private.json
python tools/supply_chain.py verify
python -m menshen.injection --check
```

### 2. 按角色短时解密取证通道

- `ForensicChannel(store, ledger)` / `Gatekeeper.open_forensic(case_id, actor=…, role=…, reason=…, ttl_seconds=…)` 按角色白名单签发 `purpose="forensic"` 的一次性授权：`forensics_investigator`（180s，全量送审证据）、`security_lead`（120s，全量）、`compliance_reviewer`（60s，仅样本文本）；`ReadGrant` 绑定 `actor/role/case_id/object_id/purpose`，消费一次即作废。
- 返回 `ForensicLease`：`evidence_ids()/text(eid)/evidence_texts()` 读取明文，`close()` 或到期（`_ensure_open` 自动 `close(reason="expired")`）即清空内存明文并失败关闭；`repr` 不含明文。
- 台账留痕：`FORENSIC_ACCESS_GRANTED` / `FORENSIC_ACCESS_DENIED` / `FORENSIC_DECRYPT_FAILED` / `FORENSIC_ACCESS_CLOSED`，只含角色、主体、理由（≤200 字）、授权号、对象号、期限与耗时，**不含原文**；报告/审批视图仍只展示脱敏内容。
- CLI `tools/forensic_access.py roles` / `open --ledger --store --case-id --actor --role --reason [--ttl] [--evidence-id] [--out]`（`--out` 写 POSIX 0600 明文集，stdout 只回元数据）。

```python
from menshen import Gatekeeper, Ledger, StubJudgeProvider

gk = Gatekeeper(Ledger("out/menshen.db"), StubJudgeProvider(), "out")
with gk.open_forensic(case_id, actor="u:forensics:li", role="forensics_investigator", reason="违规线索核查") as lease:
    texts = lease.evidence_texts()   # 租约内可读送审原件明文；退出 with 即清空并写 FORENSIC_ACCESS_CLOSED
```

### 3. 判官多窗口抽样与送审前脱敏

- `roles/judge._sample_windows(text, budget, max_windows=3)` 在总量 == `min(len(text), budget)` 前提下选首/中/尾窗口（不重叠、按位置排序；`max_windows<=1` 退化为前缀）。
- `build_request(..., sampling="windows", max_windows_per_sample=3, max_sample_chars=4000, max_request_chars=20000)`：逐窗口 `redact_text` 后再送审（`redacted` 标记），窗口间插 `OMIT_MARKER="[…省略 n 字符…]"`，请求记录 `windows[{start,end}]/raw_chars/delivered_chars/omitted_chars/sampled`；`INPUT_TRUNCATED` 事件含 `sampling/windowed_items/total_windows/redacted_items/max_windows_per_sample`，备注注明「已按多窗口抽样（首/中/尾…）送审前敏感字段已脱敏；规则引擎仍按原文全量检查」。
- `validate_findings` 的 `evidence_quote` 同时比对原文与 `redact_text(原文)`，允许模型引用脱敏片段，二者均不匹配才丢弃。

### 4. 共享预算与限流存储

- `budget.py` 新增 `SqliteBudgetStore(path, namespace="default")`（表 `budget_usage(namespace, day, tokens, calls, window)`），以 `BEGIN IMMEDIATE` 事务原子完成「校验 + 预留」，锁冲突指数退避重试，其他错误转 `BudgetExceeded`（fail-closed，不超卖）；支持 `namespace` 隔离与 `snapshot()`（含 `backend:"sqlite"`、`backend_path`、`calls_last_minute`）。
- `CallBudget` 新增 `reserve(estimated) -> Reservation` 与 `settle(reservation, actual)`：调用前原子预留 1 次调用 + 预估 token，调用后按实际 token 结算；异常路径按预估结算。默认内存后端保持兼容，`shared` 属性区分后端。
- 主控 `_run_judge` 改用 `reserve/settle`，多实例同库不会超卖；超限仍记 `JUDGE_BUDGET_EXCEEDED` 并转 L2 人工复核。

```python
from menshen import CallBudget, Gatekeeper, Ledger, SqliteBudgetStore, StubJudgeProvider

budget = CallBudget(
    daily_tokens=200_000, daily_calls=1_000, max_calls_per_minute=60,
    store=SqliteBudgetStore("out/budget.db", namespace="menshen-prod"),
)
gk = Gatekeeper(Ledger("out/menshen.db"), StubJudgeProvider(), "out", budget=budget)
```

### 5. 注入规则库外置版本化

- `menshen/injection_patterns.json`（schema `menshen.injection_patterns/v1`，当前 `version=2026-12-31.1`，24 组、14 类，含 `id/label/category/severity/regex/flags/notes`）；加载时严格校验 schema/版本/编号唯一/正则非空匹配/合法 flags/类别与严重度，非法直接抛 `InjectionConfigError`（fail-closed）。
- 自检：每条规则至少一个正例（24 条）+ 8 条正常业务负例，`python -m menshen.injection --check` 显示 `ok/patterns/categories/missing_selftests/errors`；`--list` 列规则，`--scan <文本>` 即时扫描。
- 主控事件 `INJECTION_DETECTED` 增加 `categories/severities/pattern_version/pattern_count`，备注标注规则库版本与「可能存在漏报/误报」；更新流程：改 JSON → `--check` → 跑红队回归（`retest_rms04_rms10.py`）→ 重新 `pin`。

### 6. 审批视图受控展开

- 默认 `gk.approval_view(case_id)` 与 `out/approvals/*.approval.md` 只渲染折叠占位，**不包含任何模型文本**。
- `gk.approval_view(case_id, include_model=True, identity=…, reason=…)` 要求：有效 `ApproverIdentity`（验签 + 案件绑定 + 有效期 + 工单）、非空理由；通过后写 `APPROVAL_VIEW_EXPANDED{approver_id, role, ticket_id, assertion_id, key_id, alg, reason}` 事件并渲染模型表与展开人信息；未通过一律 `GatekeeperError` 且不写事件。

### 7. 报告多渲染器净化

- `Scribe.render_report(case, events, renderer="markdown|html|text")` 与 `write_report(...)`（`.md/.html/.txt`）：Markdown 转义结构字符并做 HTML 实体转义；HTML 使用 `html.escape(quote=True)` 转义全部动态值、输出 `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` 与 `referrer no-referrer`；纯文本剔除 C0 控制字符与 bidi 覆盖字符（`\u202a-\u202e`、`\u2066-\u2069`）并折叠空白。
- `sanitize_for_renderer(value, renderer)` 供下游按目标渲染器复用；未知渲染器 `ValueError`。

### 8. FAILED 终态失败审计报告

- `Gatekeeper._fail()` 首次进入 `FAILED` 时调用 `Scribe.write_failure_report(case, ledger.events(case_id))` 生成 `reports/<case_id>.md`：在「基本信息」后插入 `## 失败说明（FAILED 终态）`（失败提示、失败备注/全部备注、需人工介入提示），其余 8 节模板不变；成功记 `REPORT_WRITTEN{report, kind:"failure"}`，失败记 `REPORT_WRITE_FAILED{kind:"failure"}`（不掩盖失败终态）。
- `VALIDATION_ERROR`、`SUBMISSION_UNAVAILABLE`（恢复失败）等所有进入 `FAILED` 的路径均生成；`retest_rms04_rms10.py` 已兼容失败终态报告的章节集合。
- 测试：`tests/test_production.py` 30 项覆盖上述 8 项；全量单测 215 项。

## 第三轮：AIBOM 独立接入 CI 与流水线（2026-12-31）

### 1. 独立 `aibom` job 与门禁

- `.github/workflows/ci.yml` 新增独立 `aibom` job（Python 3.12），与 `supply-chain` job 并行；`test` job 改为 `needs: [supply-chain, aibom]`，矩阵内仍显式执行 `python -m menshen.aibom --verify`，支持 `workflow_dispatch` 手动触发。
- 步骤顺序：`python -m menshen.aibom --verify`（模块级严格校验）→ `python tools/aibom_ci.py --report aibom-report.json --summary-out aibom-summary.md --attestation aibom-attestation.json --annotations --quiet`（报告 + 注解）→ 追加摘要到 `$GITHUB_STEP_SUMMARY` → `actions/upload-artifact@v4` 上传 `aibom-report.json`、`aibom-summary.md`、`aibom-attestation.json`、`menshen/aibom.lock.json`、`menshen/supply_chain_trust.json`（`if: always()`、`if-no-files-found: warn`、保留 90 天）。
- 失败时：退出码 1、stdout 输出 `::error title=AIBOM 校验失败::…` GitHub 注解（`%`/换行按 GitHub 规则转义），报告与摘要仍尽量落盘以便排障。

### 2. `tools/aibom_ci.py` 校验与产物

```bash
# 本地等价门禁（无需私钥）
python -m menshen.aibom --verify
python tools/aibom_ci.py \
  --report aibom-report.json \
  --summary-out aibom-summary.md \
  --attestation aibom-attestation.json \
  --annotations
# 指定受保护信任根副本 / 临时包目录
python tools/aibom_ci.py --trust /etc/menshen/supply_chain_trust.json --package-dir menshen --quiet
```

- 8 项检查（全部通过才 `ok=true`）：`trust_store`、`aibom_signature`、`aibom_components`、`aibom_dependencies`、`aibom_providers`、`provider_lock`、`signer_key`（active 且未过期）、`python_runtime`（≥3.11）；不触发任何签名操作，私钥不进入 CI。
- `aibom-report.json`（schema `menshen.aibom_ci/v1`）：`ok/errors/checks`、`aibom`（sha256、schema、key_id、组件数、providers、依赖白名单、`added/removed/changed/third_party`）、`providers`、`trust`（路径、指纹、签名密钥状态、密钥列表）、`source`（commit/ref/run_id/workflow）。
- `aibom-summary.md`：结果、提交、AIBOM 摘要、组件数、依赖策略、provider 与逐项 PASS/FAIL 表格及失败原因。
- `aibom-attestation.json`（schema `menshen.aibom_attestation/v1`）：绑定 `commit/ref/run_id`、AIBOM 路径与 sha256、签名元数据、信任根指纹/签名密钥、`verified` 与 `report_sha256`（报告规范化 JSON 摘要）。
- 新增单测 `tests/test_production.py::AibomCiTests` 4 项：仓库基线报告/摘要/证明、漂移/篡改/第三方依赖拦截（含 `::error` 注解）、吊销密钥与缺失信任根 fail-closed、CI 工作流与模块 CLI 集成；全量单测 219 项。

## 第四轮：在线防火墙边界收敛（2026-12-31）

1. **语义分类器与多轮/隐写信号**：新增 `firewall_classifier.py`（`SemanticClassifier` 协议、`SemanticSignal`、`HeuristicSemanticClassifier`），新增规则 FW-IN-08/FW-OUT-07；支持 `history` 与 `conversation_id` 自动累积多轮历史，网关已从 `messages` 提取历史传入；分类器可插拔，异常/非法输出按 FW-SYS-01 fail-closed。
2. **编解码覆盖**：Base64 片段上限可配（默认 32，超过上限即 BLOCK，避免“前 8 段之后藏内容”绕过）；支持 gzip/zlib 有界解压与多层 URL 解码；不可解析的二进制/疑似加密载荷输出 FW-IN-09（默认 FLAG，可收紧 BLOCK）；解码/解压均有字节上限并标记截断。
3. **流式检查**：新增 `FirewallStream` 与 `open_stream()/stream_input()/stream_output()`；累计缓冲 + 可配保留窗口，跨块/跨句保持上下文，可检出跨块拆分的 canary、个人信息、Base64/注入；拦截立即终止，流结束或拦截时单次写台账（`streaming=True, stream_chunks=N`）。
4. **多模态检查**：新增 `MediaPart` 与 `screen_multimodal()`；提取 `text/ocr_text/caption/alt_text/transcript` 走规则，非文本模态默认 FW-MM-01 转人工复核，part 数量/媒体字节超限 FW-MM-02 BLOCK；媒体字节不落库。
5. **共享限流与统计 + 输出侧限流**：新增 `firewall_store.py`（`MemoryFirewallStore`/`SqliteFirewallStore`，`BEGIN IMMEDIATE` 原子限流、锁冲突退避重试、namespace 隔离、聚合计数）；输入与输出均受限流，同一 `request_id` 的输入/输出配对不重复占配额，未配对输出按独立请求计费；网关可注入共享 store。
6. **自动 canary 与注入**：未配置 `canary_token` 时默认按实例自动生成（`auto_canary=True`）；提供 `prepare_system_prompt()/canary_instruction()`，网关默认把 canary 注入上游 system/developer 消息；台账只记 `canary_active` 不含明文。
7. **加密原文隔离与升级案件**：配置 `quarantine`/`quarantine_dir` 后，BLOCK/FLAG 原文加密存入隔离区，`escalate(gk, decision)` 可不再重传原文（一次性授权取回，受 TTL 限制）；支持 `auto_escalate_actions` 自动升级并关联 `case_id`，事件含 `text_source`；失败留 `FW_ESCALATION_FAILED`/`FW_QUARANTINE_FAILED`。
8. **规则动作覆盖与高敏预设**：新增 `rule_actions` 动作覆盖（如 `{"FW-OUT-05": "block"}`）与 `FirewallPolicy.high_sensitivity()`（FW-OUT-05/FW-IN-09 默认 BLOCK、内部资料词表收紧）；系统 fail-closed 规则禁止覆盖；模块级 `OUTPUT_RULES` 默认动作不变。

- 测试：新增 `tests/test_firewall_advanced.py` 56 项覆盖上述 8 项；`tests/test_firewall.py`/`tests/test_gateway.py` 同步更新（输出侧限流、canary 自动注入、规则总数 22）；全量单测 275 项；`firewall_demo.py` 扩展为 16 个场景。

## 骨架已知边界（上线前待补）

- 非对称签名与工单对接已落地，但默认 `ApprovalAuthority()` 仍使用进程内演示密钥与自动登记工单（`dev_mode=True`）；生产必须显式提供 KMS/HSM 托管的私钥与 `HttpTicketClient`/严格登记簿，并分发 `trusted_keys.json`。`HttpTicketClient` 目前为单次单向查询（无 webhook 撤销推送、无批量校验与缓存），票决时复检工单状态，工单系统不可用时 fail-closed；
- 送审材料已加密落盘并支持短时一次性授权恢复，但采用主密钥直接派生加密/认证密钥（非信封加密/KMS 托管），尚无密钥轮换与历史对象重加密流程；对象存储为本地文件系统目录（未接 S3/对象锁/WORM），授权与索引为本地 SQLite；`ReadGrant` 仅保证单次/用途/案件绑定，不防持有主密钥者的离线解密；
- 外部锚定已实现签名存证与备份导出，但 `AnchorStore` 目录仍是本地单点，需由运维定期把 `anchors.jsonl` 与 `export_backup` 产物同步到异地只读/WORM 存储；锚点记录未接第三方时间戳（TSA）或公开存证链；`cases` 写保护为连接级 SQLite authorizer（进程内生效），跨进程保护仍依赖数据库文件权限、备份与外部锚点校验；
- 并发锁与幂等键已落地，但锁 TTL 固定（30s）且长耗时操作需自行续约或拆小事务；幂等记录当前无清理/归档策略，长期运行需按保留期归档；幂等键由调用方生成，调用方未传键时仍依赖业务唯一性与人工复核；
- 历史库需显式运行 `tools/migrate_ledger.py`（`check`/`backfill`/`rebuild`）；`backfill` 只能证明“迁移时刻 cases 行与锚点一致”，不能追溯迁移前是否被篡改；`rebuild` 校验原事件链可重算一致，但不对原案件行数据真实性背书，迁移前应保留原库只读副本并双人复核；
- 规则复核台账默认 21 条规则 / 18 条条款全部 `pending_legal_review`，生产门禁（`require_production_ready=True`）在法务复核与检测校准完成前会拒绝启动；内置检测校准语料仅 14 条合成探针，真实业务需按 `tools/calibrate_rules.py` 用标注语料校准关键词表/正则/阈值并留档，`detection_config.json` 的 `calibrated` 状态由变更流程人工维护；
- 供应链签名私钥须由签发方在受控环境保管（0600 文件，推荐 KMS/HSM 桥接），不会入库；仓库内 `supply_chain_trust.json` 是信任根，任何新增/轮换/吊销必须 `--rotate-trust` 并作为独立评审项，生产建议由 CI/运维注入只读副本（`--trust` / `MENSHEN_SUPPLY_CHAIN_TRUST`）；KMS 桥接仅约定 stdin/stdout 子进程协议，远程 KMS 的鉴权、重试、限流与调用审计需在桥接脚本中自行实现；CI 无签名私钥只能执行 `verify`，重新 `pin` 需在受控环境由签发方执行；
- AIBOM CI 报告/摘要/证明是未再签名的构建产物：`aibom-attestation.json` 仅绑定 commit/ref/AIBOM sha256/报告摘要，其可信度依赖 CI 平台与 artifact 访问控制，高保证场景应叠加 GitHub OIDC/制品库签名或内部存证；`aibom`/`supply-chain` 两个 job 并行执行，报告与锁定校验通过后仍以 `test` 矩阵为准；artifact 默认保留 90 天，需按审计留存要求转存；
- 取证通道的短时明文仅存在于本地进程内存租约中，无法防进程内存转储/调试器读取；`tools/forensic_access.py` 的 stdout 或 `--out` 明文文件需按涉密数据管理并及时清理；台账事件不含原文但会记录主体/角色/理由，角色白名单与 TTL 上限为默认策略，调整须评审并重新 `pin`；跨主机取证仍需集中式 KMS 与对象存储；
- 多窗口抽样固定首/中/尾最多 3 窗，窗口之间未覆盖内容可能仍有语义风险遗漏；送审前脱敏可避免敏感字段外发但可能损失语义；整包超出 20,000 字符后尾部样本整体省略（仅记 `omitted_items/omitted_chars`），需人工复核兜底；引用校验允许引用原文或脱敏文本，仍可能放过非逐字改写式幻觉；注入规则库为启发式（当前 24 组），存在漏报/误报，需持续更新 JSON、跑 `--check` 与红队回归并重新 `pin`；
- `SqliteBudgetStore` 共享存储适用于同机/共享文件系统多进程，跨机多实例需替换为 Redis/数据库等实现相同 `BudgetStore` 协议的集中式存储；自然日与分钟窗口按主机墙钟划分（需 NTP 同步）；高并发锁竞争下重试耗尽会抛 `BudgetExceeded`（fail-closed 转人工，不超卖）；用量记录尚无归档/清理策略；
- 审批视图受控展开是 `Gatekeeper.approval_view` 这一受控入口的展示门禁：直接调用 `Scribe.render_approval_view(..., include_model=True)` 或读取台账 `history` 中模型字段可绕过留痕，生产应将 `Scribe` 作为内部组件限制直调；展开理由截断 200 字符；HTML 渲染器只是安全基线，下游若再经富文本/模板/PDF 转换仍需按目标渲染器再次净化并保持 CSP/沙箱；
- `FAILED` 终态失败报告仅在首次进入 `FAILED` 时生成一次（重复失败只追加事件），失败原因截断 500 字符；若报告写入失败仅记 `REPORT_WRITE_FAILED`，需监控该事件并补生成；失败报告为技术留痕，不构成正式合规结论；
- 防火墙语义分类器默认是零依赖启发式（只作 FLAG 线索，不构成模型审核结论）：越狱变体、隐写（仅不可见字符/同形字启发式，不含图片/音频隐写）与多轮诱导仍可能漏报，生产应注入自有分类器并配合人工复核；多轮检测依赖调用方传 `history`/`conversation_id`（网关已从 messages 提取），超过 12 轮或 512 会话的早期历史不再参与；分类器异常/非法输出会 fail-closed 拦为 FW-SYS-01，需监控；
- 防火墙编解码默认最多 32 段 Base64、单段原始上限 8,192 字节、解压上限 128KB、URL 深度 2；gzip/zlib 只覆盖常见单层压缩，其它压缩/加密格式不解密、仅以 FW-IN-09 标记（默认 FLAG，可用 `rule_actions` 收紧为 BLOCK），超限截断部分仍需人工复核；嵌套 Base64 不做递归解码；
- 流式检查的累计文本保存在进程内存，受 `max_input_chars`/`max_output_chars` 约束；保留窗口默认 128 字符，设得过小会漏检跨边界的 PII/令牌/编码模式；拦截前已发出的前缀无法撤回，调用方收到 BLOCK 必须以 `decision.text`（拒绝话术或输入空串）替换；流式只在拦截或 finish 时写一条事件，不落分片轨迹；
- 多模态只审核调用方提供的 OCR/字幕/描述文本与模态数量/字节上限，不解析图片/音频/视频/文件字节本身；非文本模态默认 FW-MM-01 FLAG（可按策略覆盖），深度审核需外接专用多模态审核服务；媒体字节只计数不持久化；
- `SqliteFirewallStore` 适用于同机/共享文件系统，跨机需实现相同 `FirewallStore` 协议（如 Redis/集中式网关存储）；限流窗口按调用方传入时钟（`Firewall.clock`），多机需 NTP；锁重试耗尽或存储异常时 rate_check 抛错并经 FW-SYS-01 fail-closed；计数无归档/清理策略；输出配对依赖相同 `request_id`，未复用 `request_id` 的输出按独立请求计费；`namespace` 隔离多租户；
- 自动 canary 默认每个 `Firewall` 实例生成随机令牌，多实例共享同一系统提示时须显式配置相同 `canary_token` 或由密钥管理统一注入；`prepare_system_prompt()` 只在调用方/网关实际把令牌写入系统提示时生效，未注入则 FW-OUT-03 无法发现提示泄露；`auto_canary=False` 且未配置 token 时该规则不生效；canary 不写台账但会出现在提示文本中，需按密钥管理；
- 原文隔离区复用 `SubmissionStore` 的本地主密钥加密（主密钥文件在隔离目录内，非 KMS 信封加密），对象不会自动过期删除，需按保留期清理；`escalate` 取回依赖一次性授权与 TTL（默认 3600s，最大 86400s），过期/隔离失败时须调用方重传；`auto_escalate_actions` 同步执行 Gatekeeper 流程可能拖慢请求路径，生产建议仅对 BLOCK 启用或外层异步升级；
- 规则动作覆盖只改变决策聚合/动作，不改变规则检测事实；FW-SYS-01/02 禁止覆盖；`high_sensitivity()` 只是策略预设，内部资料词表与阈值仍需按业务校准；网关 HTTP 层仍不支持流式与多模态（底层 Firewall API 已支持，网关未暴露），且网关仍不自动创建案件（可在 Firewall 层配置自动升级或外层调用 escalate）。
- 网关无 TLS、无 HTTP keep-alive（每个响应后关闭连接），生产需部署在反向代理/服务网格后；未实现流式、多模态与工具调用（`stream=true`、非文本 `content`、上游工具调用响应均明确拒绝）；
- 网关默认单进程服务，限流与统计在进程内（可注入 `SqliteFirewallStore`/`--firewall-store` 共享），SQLite 连接由网关内部锁串行化；多实例部署需外部共享存储、共享限流（同一 namespace）与负载均衡；
- 网关不自动把拦截升级为审计案件（不调用 `Firewall.escalate`），需外层在收到 403/决策头后按需提交；管理接口仅单一共享令牌、无细粒度 RBAC；
- 每个上游 choice 都会单独过输出防火墙并各记一条 `FW_OUTPUT_*` 事件；请求仅转发白名单字段且固定非流式；上游响应必须为 OpenAI 兼容同步 JSON，错误响应体不透传；
- 四类技术审计只基于提交的网络包/数据包/源码/日志包做确定性检查，不接入云厂商 API、不连接 SIEM 或日志平台、不采集运行时状态；Nmap 扫描需另行授权执行；
- 网络审计的端口/协议映射、防火墙、DNS、SNMP 等为内置默认表，自定义端口与业务命名可能漏报或需人工校准；`PASS`/`WARN`/`FAIL` 仅为规则层判断，待核实项须人工确认后才能作为合规结论；
- `dataaudit` 样本扫描仅覆盖内置正则类别（身份证/银行卡/手机号/邮箱/凭据），不做 OCR、压缩包或加密内容检测，且只统计数量不保留原值；备份/留存/跨境判断依赖输入包字段真实性；
- `logaudit` 只分析提交的审计包，不直接读取日志文件或 SIEM；样本扫描为单条正则计数，不做跨事件关联分析与 UEBA/基线建模；`LOG-09` 凭据识别覆盖 `password/token/secret/api_key/Bearer/sk-` 等常见模式，业务自定义字段可能漏报；`LOG-14` 仅识别内置的清除/停采集动作名，需按实际审计事件字典扩展；日志字段结构化检查要求 `timestamp/actor/action/result` 或其别名齐全，非结构化日志会以「待核实」提示；
- `codeaudit` 不做跨文件数据流/污点分析与依赖漏洞库比对，Python 之外的语言为行级正则（存在漏报），需配合 SAST/SCA 工具；依赖固定仅检查 `requirements*.txt` 是否使用 `==`；
- 技术审计报告与台账未做数字签名/时间戳（仅哈希链 + `digest`），对外交付时需叠加签章、时间戳与存证。

## 开源许可与贡献

- 许可证：[MIT](LICENSE)。
- 安全漏洞：请按 [SECURITY.md](SECURITY.md) 私下报告，不要通过公开 Issue 披露；报告中请使用合成数据，不要附带真实凭据或个人信息。
- 参与贡献：见 [CONTRIBUTING.md](CONTRIBUTING.md)（开发环境、提交前检查、代码约定）。
- 持续集成：`.github/workflows/ci.yml` 由独立的 `supply-chain` job（`python tools/supply_chain.py verify`）与 `aibom` job（`python -m menshen.aibom --verify` + `tools/aibom_ci.py` 报告/摘要/证明并上传 artifact）共同做强制门禁，`test` job 通过 `needs: [supply-chain, aibom]` 被其阻塞，再在 Python 3.11 / 3.12 / 3.13 矩阵中执行字节码编译、`tools/supply_chain.py verify`、`python -m menshen.aibom --verify`、全量单测（275 项）与四个演示脚本；未重新 `pin` 的 `menshen/` 变更会阻塞合并。
