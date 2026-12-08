# 路线图（Roadmap）

> security-skill 技能库的发展规划。技能按"高频刚需优先、合规优先"原则逐步补充。

## 已发布

### v0.1 pentest-report-generator（渗透测试报告生成器）✅

- [x] 技能主文件 SKILL.md（含四道合规闸门）
- [x] 报告模板 references/report-template.md
- [x] 风险定级矩阵 references/severity-matrix.md（CVSS 4.0 + OWASP 2021）
- [x] 示例输入/输出 examples/

### v0.2 pentest-risk-rater（漏洞风险定级助手）✅

输入漏洞描述，输出 CVSS 4.0 向量与等级、OWASP 映射、定级理由。

- [x] 技能主文件 SKILL.md
- [x] 计分脚本 scripts/cvss4_score.py（官方 cvss 库计算，杜绝手算误差）
- [x] 指标选择指南 references/cvss4-metric-guide.md（逐指标选值规则）
- [x] 风险定级矩阵 references/severity-matrix.md
- [x] 示例输入/输出 examples/（4 类漏洞定级演示）

### v0.3 evidence-sanitizer（证据整理与脱敏工具）✅

输入原始证据（日志、请求包、截图文本），输出脱敏后、可放入报告的证据片段。

- [x] 技能主文件 SKILL.md
- [x] 脱敏规则 references/sanitization-rules.md（类型识别表 + 保留/移除边界 + 检查清单）
- [x] 示例 examples/（4 类原始证据 → 脱敏后对照：请求包/日志/工具输出/接口响应）

### v0.4 scanner-parser（扫描结果解析器）✅

输入 Nmap / nuclei 原始输出，输出结构化发现 JSON（可直接喂给报告生成器）。

- [x] 技能主文件 SKILL.md
- [x] 解析指南 references/parser-guide.md（nmap/nuclei 字段映射、过滤去重、合规约束）
- [x] 示例 examples/（nmap 文本 + nuclei jsonl → findings JSON）
- [x] 输出与 report-generator 输入 schema 打通（cvss 字段改为可选，由 risk-rater 补分）

### v0.5 工程化 ✅

把合规闸门从提示词约束变成可执行脚本，并补齐回归测试。

- [x] `scripts/validate.py` 增加 `--strict` / `--json`，补 severity 与 CVSS 一致性校验
- [x] `scripts/render_report.py`：白名单字段渲染 + HTML 转义 + 长度截断，校验失败拒绝生成
- [x] `tests/`：28 个用例（校验规则、退出码、CVSS 档位、渲染闸门）
- [x] `.github/workflows/ci.yml`：3.10/3.11/3.12 矩阵 + 冒烟
- [x] `pyproject.toml` / `requirements*.txt` / `CHANGELOG.md`

### v0.6 Burp 导出支持（规划）

- 待收集真实 Burp 导出样例后补充解析规则（格式不标准，不凭空猜）

## 规划中

### v1.0 稳定版

- [ ] 技能库目录标准化（skills/ 统一结构规范）
- [ ] 全技能中英双语
- [ ] 企业版能力：批量报告、团队模板管理（可商业化方向）
- [ ] 社区贡献指南 CONTRIBUTING.md

## 设计原则（长期约束）

1. **合规优先**：每个技能必须内置授权校验，红线内容（免杀/武器化/数据窃取）永不收录。
2. **高频刚需优先**：先做渗透从业者每天都要用的工作流，不做低频花活。
3. **可验证**：每个技能必须有输入输出示例，质量可被社区验证。
4. **防御视角**：输出物是报告、评估、修复建议，不是攻击载荷。

## 开放问题

- [x] 是否接入 CI 对 SKILL.md 做结构校验
- [ ] 是否提供在线 Demo（报告生成演示页）
- [ ] 是否支持多语言报告模板（EN / 中）
