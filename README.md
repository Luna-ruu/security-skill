# security-skill

> ⚠️ **仅限已获授权的安全测试使用**。本项目只做防御侧的渗透测试工作流，不含任何攻击性能力。违规使用后果自负（见 [COMPLIANCE.md](./COMPLIANCE.md)）。

> 网络安全渗透测试的 Agent 技能库（Agent Skills）。
> 把渗透测试里重复性高的标准流程做成 AI 智能体技能。

**当前状态**：v0.4 · 四个技能已发布（报告生成器 + 风险定级助手 + 证据脱敏工具 + 扫描结果解析器）

## 演示

![Demo](docs/demo.gif)

> 输入结构化发现（JSON）→ 自动校验授权与证据 → 输出符合行业标准的渗透测试报告（Markdown/HTML）。

## 为什么做这个项目

渗透测试从业者每天都要处理大量重复工作：写测试报告、整理证据、风险定级、输出修复建议。这些事依赖专业经验，但流程高度固定，适合做成 Agent 技能。

本项目把这些工作流封装成 Agent 技能，让 AI 智能体（Claude Code、Cursor、Codex 等）在**已授权**的安全测试场景里直接可用。

## 合规红线（请先读）

本项目**只做防御视角的安全工作流**，不做任何攻击性能力：

- ✅ 测试报告生成、风险定级、证据整理、修复建议
- ✅ 漏洞分析与影响评估（面向防御）
- ❌ 免杀、木马生成、数据窃取、利用链武器化
- ❌ 未授权目标的任何测试行为（技能内置授权校验）

详细边界见 [COMPLIANCE.md](./COMPLIANCE.md)。**违规使用本项目产生的后果由使用者自行承担。**

## 技能列表

| 技能 | 说明 | 状态 |
|------|------|------|
| [pentest-report-generator](./skills/pentest-report-generator/) | 渗透测试报告生成器：输入结构化发现，输出专业合规的测试报告 | ✅ v0.1 |
| [pentest-risk-rater](./skills/pentest-risk-rater/) | 漏洞风险定级助手：输入漏洞描述，输出 CVSS 4.0 向量 + 脚本计算分数 + OWASP 映射 + 定级理由 | ✅ v0.2 |
| [evidence-sanitizer](./skills/evidence-sanitizer/) | 证据整理与脱敏：把原始证据（日志/请求包/工具输出）处理成可放进报告的脱敏片段 | ✅ v0.3 |
| [scanner-parser](./skills/scanner-parser/) | 扫描结果解析：把 nmap / nuclei 输出转成结构化 findings，直接喂报告生成器 | ✅ v0.4 |

## 快速开始

### 方式一：Claude Code / Codex（Agent 技能标准）

将 `skills/pentest-report-generator/` 目录放入你的 Agent Skills 目录（如 `~/.claude/skills/`），然后向模型描述任务：

```
请为以下渗透测试发现生成一份测试报告：
目标：https://example.com（已获甲方授权，授权书编号 AUTH-2026-001）
发现：[粘贴 findings 内容]
```

### 方式二：手动调用（纯文本）

直接将结构化发现（JSON）粘贴给任意大模型，附上技能中的 SKILL.md 说明，即可获得报告输出。结构化 JSON 格式见 [examples/input.json](./skills/pentest-report-generator/examples/input.json)。

### 方式三：本地校验（推荐先做）

发布前/使用前先校验输入文件结构，避免常见错误：

```bash
python scripts/validate.py                                    # 校验示例
python scripts/validate.py path/to/your/input.json            # 校验你的输入
```

脚本会拦截：缺授权字段、CVSS 越界、OWASP 格式错、证据强度不足（闸门 2）、红线数据提取载荷等。

## 项目结构

```
security-skill/
├── README.md
├── LICENSE                    # MIT
├── COMPLIANCE.md              # 合规红线与设计原则
├── SECURITY.md                # 安全政策与漏洞披露渠道
├── docs/
│   ├── roadmap.md             # 路线图
│   └── demo.gif               # 技能演示动画
├── scripts/
│   └── validate.py            # 输入校验脚本（闸门 1/2 + 红线检测）
├── skills/
│   ├── pentest-report-generator/
│   │   ├── SKILL.md           # 技能主文件
│   │   ├── references/
│   │   │   ├── report-template.md   # 报告模板
│   │   │   ├── severity-matrix.md   # 风险定级矩阵
│   │   │   └── data-sanitization.md # 数据脱敏规范
│   │   └── examples/
│   │       ├── input.json     # 示例输入
│   │       └── output.md      # 示例输出
│   └── pentest-risk-rater/
│       ├── SKILL.md           # 技能主文件
│       ├── scripts/
│       │   └── cvss4_score.py # CVSS 4.0 计分脚本（官方库计算）
│       ├── references/
│       │   ├── cvss4-metric-guide.md # 向量指标选择指南
│       │   └── severity-matrix.md    # 风险定级矩阵
│       └── examples/
│           ├── input.json     # 示例输入（漏洞描述）
│           └── output.md      # 示例输出（定级结果）
│   └── evidence-sanitizer/
│       ├── SKILL.md           # 技能主文件
│       ├── references/
│       │   └── sanitization-rules.md # 脱敏规则与检查清单
│       └── examples/
│           ├── input-raw.md          # 原始证据（未处理）
│           └── output-sanitized.md   # 脱敏后证据（可直接入报告）
```

## 路线图

- [x] v0.1 渗透测试报告生成器
- [x] v0.2 漏洞风险定级助手（CVSS 4.0 自动打分）
- [x] v0.3 证据整理与脱敏工具
- [x] v0.4 扫描结果解析与摘要（Nmap / nuclei）
- [ ] v0.5 报告生成器集成 Burp 导出
- [ ] v1.0 技能库稳定版 + 企业版能力

详细规划见 [docs/roadmap.md](./docs/roadmap.md)。

## 许可证

[MIT](./LICENSE)

## GitHub Topics（发布时建议设置）

`agent-skills` `penetration-testing` `cybersecurity` `claude-skills` `claude-code` `cursor` `codex` `pentest` `security-tools` `llm` `security-reporting` `vulnerability-report` `cvss` `owasp`
