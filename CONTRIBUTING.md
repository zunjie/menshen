# 参与贡献

感谢你愿意改进门神。项目坚持**零第三方依赖**（仅 Python 3.11+ 标准库），并以确定性规则、可追溯台账和安全默认值为核心约束。

## 开发环境

```bash
git clone https://github.com/zunjie/menshen.git
cd menshen
python -m unittest discover -s tests -p "test_*.py" -v
python -m menshen.audit_demo      # 技术审计演示（网络/数据/代码/日志）
python -m menshen.demo            # 三道门审批演示
python -m menshen.firewall_demo   # 在线防火墙演示
python -m menshen.gateway_demo    # 真实 HTTP 网关演示
```

## 提交前检查

1. 全量单测通过：`python -m unittest discover -s tests -p "test_*.py"`；
2. 改动了 `menshen/` 下文件或模型适配器后，重建并校验供应链锁定与 AIBOM（私钥不入库，推荐 `--key ~/.menshen/supply-chain/supply_chain_private.json` 或 KMS/HSM 桥接）：

   ```bash
   python tools/supply_chain.py pin --key ~/.menshen/supply-chain/supply_chain_private.json
   python tools/supply_chain.py verify
   python -m menshen.aibom --verify
   python tools/aibom_ci.py --quiet --report out/aibom-report.json --summary-out out/aibom-summary.md
   ```

   CI 设独立的 `supply-chain` 与 `aibom` job（后者校验 AIBOM 并上传报告/摘要/证明 artifact）；未重新 `pin` 的 `menshen/` 变更会直接阻塞合并。

3. 不要提交 `out/`、`*.db`、`__pycache__/`、`.workbuddy/` 以及红队沙箱产物（已在 `.gitignore` 中忽略）；
4. 不要提交任何真实凭据、真实个人信息或生产日志。测试探针（证件号、手机号、密钥）请在运行时用字符串拼接生成，避免在仓库中留下可识别字面量。

## 代码约定

- **安全默认**：新增功能遵循 fail-closed（异常/留痕失败即拒绝或阻断）、最小权限与 Rule of Two；
- **不落原文**：报告、台账、错误信息中不写入原始凭据、证件号、手机号或样本原文；样本扫描只统计数量；
- **待核实标记**：证据不足或格式不可解析时标记 `needs_manual=True`，不要猜测结论；
- **动态文本转义**：报告与视图中的动态文本统一经 `md_cell()` 转义、截断；
- **规则编号**：技术审计规则按域编号（`NET-xx` / `DATA-xx` / `CODE-xx` / `LOG-xx`），每条规则需有标题、整改建议与 CWE（如适用）；
- **延迟导入**：新增可执行模块需在 `menshen/__init__.py` 的 `_LAZY_EXPORTS` 登记，避免 `python -m` 触发 runpy 告警。

## 提交 Pull Request

- 一个 PR 聚焦一个主题，说明变更动机、影响的规则/模块与验证方式；
- 行为变更请补充对应单测（正例 + 反例 + 边界），涉及报告格式时同步更新 `README.md`；
- 涉及新增规则或策略快照时，请说明是否更新 `security_assessment/artifacts/policy.json` 与 `tools.json`（并归档旧版快照）；
- 提交即表示你同意以 MIT 许可（见 `LICENSE`）发布你的贡献。

## 报告问题

- 普通缺陷、规则漏报/误报、功能建议请使用 GitHub Issues，并附最小合成复现样例；
- 安全漏洞请按 `SECURITY.md` 私下报告，不要公开披露。
