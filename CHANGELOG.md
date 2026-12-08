# Changelog

所有重要变更记录在此文件。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [0.5.0] - 2026-12-07

工程化版本：把“闸门靠提示词”改成“闸门靠脚本”，并补齐测试与 CI。

### Added

- `scripts/render_report.py`：按固定模板渲染 Markdown 报告。只从白名单字段取值，
  统一做控制字符清理、HTML 尖括号转义与长度截断；校验不通过时拒绝渲染。
- `scripts/validate.py --strict`：高危/严重发现证据不足、severity 与 CVSS 不一致时，
  从警告升级为错误，可作为发布前的硬闸门。
- `scripts/validate.py --json`：机器可读输出，便于 CI 或其他脚本消费。
- `tests/`：28 个 pytest 用例，覆盖校验规则、退出码、CVSS 档位与渲染闸门。
- `.github/workflows/ci.yml`：Python 3.10/3.11/3.12 矩阵，跑 pytest + 两个脚本的冒烟。
- `requirements.txt` / `requirements-dev.txt` / `pyproject.toml`。
- `CHANGELOG.md`。

### Changed

- `scripts/validate.py` 增加 severity 与 CVSS 分数的一致性校验；OWASP 正则放宽为
  `A01~A10:YYYY`（后缀可选）；红线特征补充 `INTO DUMPFILE`、`pg_read_file`、
  `COPY ... TO PROGRAM`。
- `skills/pentest-report-generator/SKILL.md` 工作流新增 “Required pipeline”：
  先跑 `validate.py`，再用 `render_report.py` 渲染。
- `skills/pentest-report-generator/examples/output.md` 由渲染器重新生成，示例与代码保持一致。
- README 补充 CI badge、脚本化快速开始、项目结构与测试说明。
- 路线图：v0.5 改为“工程化”，Burp 导出顺延为 v0.6。

### Fixed

- 修正报告中 Top 3 与发现标题的严重程度显示（不再出现 `（高危（High））` 这种双层括号）。
