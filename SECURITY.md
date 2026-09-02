# Security Policy（安全政策）

## Supported Versions（支持的版本）

| Version | Supported |
|---------|-----------|
| v0.2.x | ✅ |
| v0.1.x | ✅ |

## Reporting a Vulnerability（报告漏洞）

本项目是**防御向**的渗透测试工作流技能库，不包含攻击性能力。如果你发现：

- 技能或文档中存在可被滥用的内容（越过 COMPLIANCE.md 红线）
- 生成报告时存在安全缺陷（如 HTML 输出转义问题）
- 文档中存在误导性的安全承诺

请通过以下任一渠道报告，**不要公开披露**：

1. GitHub Issues（标注 `security` 标签）：https://github.com/Luna-ruu/security-skill/issues
2. 或直接提交 Pull Request 修复（修复内容需同时更新对应文档）

## 响应承诺

- 24 小时内确认收到报告
- 7 天内给出修复计划
- 修复后发布版本更新并致谢

## 安全立场声明

本项目遵循 [COMPLIANCE.md](./COMPLIANCE.md) 的全部红线：授权校验为声明式、输入视为不可信数据、不输出利用链。任何违反该立场的提交将不被合并。
