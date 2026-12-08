# security-skill

[![CI](https://github.com/Luna-ruu/security-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Luna-ruu/security-skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](./pyproject.toml)

> ⚠️ **仅限已获授权的安全测试使用**。本项目只做防御侧的渗透测试工作流，不含任何攻击性能力。违规使用后果自负（见 [COMPLIANCE.md](./COMPLIANCE.md)）。

> 网络安全渗透测试的 Agent 技能库（Agent Skills）。
> 把渗透测试里重复性高的标准流程做成 AI 智能体技能。

**当前状态**：v0.5 · 四个技能 + 两个命令行脚本（校验、渲染）+ 单元测试与 CI

## 演示

![Demo](docs/demo.gif)

> 输入结构化发现（JSON）→ 脚本校验授权与证据 → 脚本渲染报告 → 输出 Markdown。

## 快速开始

### 0. 安装依赖

```bash
pip install -r requirements.txt
```

### 1. 校验输入（闸门 1/2/3）

```bash
python scripts/validate.py                                    # 校验示例
python scripts/validate.py path/to/your/input.json            # 校验你的输入
python scripts/validate.py --strict path/to/your/input.json   # 证据不足也直接判失败
```

退出码：`0` 通过、`2` 仅有警告、`1` 有错误（拒绝继续）。脚本会拦：缺授权字段、缺必填字段、
重复 ID、非法 severity、CVSS 越界、severity 与 CVSS 不一致、OWASP 格式错、证据强度不足、红线载荷。

### 2. 渲染报告

```bash
python scripts/render_report.py path/to/your/input.json -o report.md
```

渲染器只从白名单字段取值，统一做 HTML 转义与长度截断；校验不通过时直接拒绝生成。
无证据、或高危/严重但证据不足的发现会被移到附录「待验证」，不进入正文。

### 方式二：Claude Code / Cursor / Codex

把 `skills/pentest-report-generator/` 放进你的 Agent Skills 目录（如 `~/.claude/skills/`），
然后描述任务。SKILL.md 的工作流第一条就是“先跑 `scripts/validate.py`，非 0 不生成”。

```
请为以下渗透测试发现生成一份测试报告：
目标：https://example.com（已获甲方授权，授权书编号 AUTH-2026-001）
发现：[粘贴 findings 内容]
```

### 方式三：纯文本

把 `skills/pentest-report-generator/SKILL.md` 连同 findings JSON 一起贴给任意大模型。
结构化格式见 [examples/input.json](./skills/pentest-report-generator/examples/input.json)。

## 为什么做这个项目

渗透测试从业者每天都要处理大量重复工作：写测试报告、整理证据、风险定级、输出修复建议。
这些事依赖专业经验，但流程高度固定，适合做成 Agent 技能。

本项目把这些工作流封装成 Agent 技能，让 AI 智能体在**已授权**的安全测试场景里直接可用。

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
| [pentest-report-generator](./skills/pentest-report-generator/) | 渗透测试报告生成器：输入结构化发现，输出专业合规的测试报告（配 `render_report.py`） | ✅ v0.5 |
| [pentest-risk-rater](./skills/pentest-risk-rater/) | 漏洞风险定级助手：输入漏洞描述，输出 CVSS 4.0 向量 + 脚本计算分数 + OWASP 映射 + 定级理由 | ✅ v0.2 |
| [evidence-sanitizer](./skills/evidence-sanitizer/) | 证据整理与脱敏：把原始证据（日志/请求包/工具输出）处理成可放进报告的脱敏片段 | ✅ v0.3 |
| [scanner-parser](./skills/scanner-parser/) | 扫描结果解析：把 nmap / nuclei 输出转成结构化 findings，直接喂报告生成器 | ✅ v0.4 |

## 项目结构

```
security-skill/
├── README.md
├── LICENSE                    # MIT
├── COMPLIANCE.md              # 合规红线与设计原则
├── SECURITY.md                # 安全政策与漏洞披露渠道
├── CHANGELOG.md               # 版本变更记录
├── pyproject.toml             # 项目元数据与 pytest 配置
├── requirements.txt           # 运行依赖（cvss）
├── requirements-dev.txt       # 开发依赖（pytest）
├── .github/workflows/ci.yml   # CI：3.10/3.11/3.12 + pytest + 冒烟
├── docs/
│   ├── roadmap.md
│   └── demo.gif
├── scripts/
│   ├── validate.py            # 输入校验（闸门 1/2/3）
│   └── render_report.py       # 报告渲染（白名单字段 + 转义 + 截断）
├── tests/
│   ├── test_validate.py       # 校验规则与退出码
│   ├── test_cvss4.py          # CVSS 4.0 分数与档位
│   └── test_render_report.py  # 闸门、转义、截断
└── skills/
    ├── pentest-report-generator/
    │   ├── SKILL.md
    │   ├── references/        # 报告模板、定级矩阵、脱敏规范
    │   └── examples/
    ├── pentest-risk-rater/
    │   ├── SKILL.md
    │   ├── scripts/cvss4_score.py
    │   ├── references/
    │   └── examples/
    ├── evidence-sanitizer/
    │   ├── SKILL.md
    │   ├── references/
    │   └── examples/
    └── scanner-parser/
        ├── SKILL.md
        ├── references/
        └── examples/
```

## 开发与测试

```bash
pip install -r requirements-dev.txt
pytest                                   # 28 个用例：校验规则、CVSS 档位、渲染闸门
python scripts/validate.py skills/pentest-report-generator/examples/input.json
python scripts/render_report.py skills/pentest-report-generator/examples/input.json -o /tmp/report.md
```

CI 会在 Python 3.10/3.11/3.12 上跑上述三步。

## 路线图

- [x] v0.1 渗透测试报告生成器
- [x] v0.2 漏洞风险定级助手（CVSS 4.0 自动打分）
- [x] v0.3 证据整理与脱敏工具
- [x] v0.4 扫描结果解析与摘要（Nmap / nuclei）
- [x] v0.5 工程化：闸门脚本化、报告渲染器、单元测试与 CI
- [ ] v0.6 报告生成器集成 Burp 导出
- [ ] v1.0 技能库稳定版 + 企业版能力

详细规划见 [docs/roadmap.md](./docs/roadmap.md)。

## 许可证

[MIT](./LICENSE)

## GitHub Topics

`agent-skills` `penetration-testing` `cybersecurity` `claude-skills` `claude-code` `cursor` `codex` `pentest` `security-tools` `llm` `security-reporting` `vulnerability-report` `cvss` `owasp`
