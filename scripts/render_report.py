#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
security-skill 报告渲染器
把通过校验的 findings JSON 渲染成 Markdown 报告（固定模板、白名单字段）。

用法：
    python scripts/render_report.py input.json                 # 输出到 stdout
    python scripts/render_report.py input.json -o report.md    # 写入文件
    python scripts/render_report.py --strict input.json        # 证据闸门升级为错误

闸门：
    1. 校验不通过（validate.py 报错）→ 拒绝渲染，退出码 1；
    2. 无证据、或高危/严重但证据不足的发现 → 移入附录「待验证」，不进入正文。

设计约束（见 COMPLIANCE.md 闸门 3/4）：
    - 报告只从结构化字段填充，不做自由文本拼接；
    - 所有用户提供的文本先做控制字符清理、HTML 尖括号转义、长度截断；
    - 输出 Markdown，不渲染任何原始 HTML。
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from validate import load_input, validate  # noqa: E402

SEVERITY_LABELS = {
    "critical": "严重（Critical）",
    "high": "高危（High）",
    "medium": "中危（Medium）",
    "low": "低危（Low）",
    "none": "信息（Info）",
}
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1}
SEVERITY_SHORT = {
    "critical": "严重", "high": "高危", "medium": "中危",
    "low": "低危", "none": "信息",
}
PRIORITY = {"critical": "P0", "high": "P0", "medium": "P1", "low": "P2", "none": "P3"}
FIELD_LIMIT = 4000


def clean(value, limit: int = FIELD_LIMIT) -> str:
    """清理用户提供的文本：去控制字符、转义尖括号、截断。"""
    text = str(value if value is not None else "")
    text = "".join(ch for ch in text if ch == "\n" or ch >= " ")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    if len(text) > limit:
        text = text[:limit].rstrip() + f"\n\n> …（已截断，原文共 {len(text)} 字符）"
    return text


def cell(value) -> str:
    """表格单元格：转义竖线并压成单行。"""
    return clean(value, 500).replace("|", "\\|").replace("\n", " ")


def has_strong_evidence(finding: dict) -> bool:
    evidence = str(finding.get("evidence", "")).strip()
    if len(evidence) < 30:
        return False
    lowered = evidence.lower()
    return any(k in lowered for k in ("request", "response", "tim", "log"))


def is_verified(finding: dict) -> bool:
    """闸门 2：无证据的发现一律待验证；高危/严重还要求证据强度。"""
    if not str(finding.get("evidence", "")).strip():
        return False
    severity = str(finding.get("severity", "")).lower()
    if severity in {"critical", "high"} and not has_strong_evidence(finding):
        return False
    return True


def render(data: dict) -> str:
    auth = data.get("authorization") or {}
    findings = [f for f in data.get("findings", []) if isinstance(f, dict)]
    verified = [f for f in findings if is_verified(f)]
    unverified = [f for f in findings if not is_verified(f)]
    scope = data.get("scope") or {}

    counts = {key: 0 for key in SEVERITY_RANK}
    for f in verified:
        sev = str(f.get("severity", "none")).lower()
        counts[sev if sev in counts else "none"] += 1

    lines: list[str] = []
    add = lines.append

    add("# 渗透测试报告")
    add("")
    add("## 一、封面与授权声明")
    add("")
    add("| 项目 | 内容 |")
    add("|------|------|")
    add(f"| 测试目标 | {cell(auth.get('target', '-'))} |")
    add(f"| 委托方 | {cell(auth.get('client', '-'))} |")
    add(f"| 授权编号 | {cell(auth.get('auth_ref', '-'))} |")
    add(f"| 测试时间 | {cell(auth.get('test_period', '-'))} |")
    add(f"| 授权范围 | {cell(auth.get('scope', '-'))} |")
    add("")
    add("**授权声明**：本次测试已获得委托方书面授权，仅在授权范围与授权时间内进行。"
        "本声明为使用方提供，工具不校验授权书真实性。")
    add("")
    add("**保密声明**：本报告包含敏感信息，仅限委托方内部使用。")
    add("")

    add("## 二、执行摘要")
    add("")
    add("| 严重程度 | 数量 |")
    add("|---------|------|")
    for key in ("critical", "high", "medium", "low", "none"):
        add(f"| {SEVERITY_LABELS[key]} | {counts[key]} |")
    add(f"| **合计** | **{len(verified)}** |")
    add("")
    if unverified:
        add(f"> 另有 {len(unverified)} 条发现因证据不足标记为「待验证」，见附录 B。")
        add("")

    top = sorted(verified, key=lambda f: -SEVERITY_RANK.get(str(f.get("severity", "none")).lower(), 0))[:3]
    if top:
        add("**关键发现（Top 3）**")
        add("")
        for i, f in enumerate(top, start=1):
            sev = str(f.get("severity", "none")).lower()
            add(f"{i}. {clean(f.get('name', '-'), 200)} — {clean(f.get('impact', '-'), 300)}"
                f"（{SEVERITY_SHORT.get(sev, sev)}）")
        add("")

    add("## 三、测试范围与方法")
    add("")
    add("| 项目 | 内容 |")
    add("|------|------|")
    add(f"| 目标资产 | {cell(auth.get('target', '-'))} |")
    add(f"| 授权范围 | {cell(auth.get('scope', '-'))} |")
    add(f"| 测试时间 | {cell(auth.get('test_period', '-'))} |")
    add("")
    methods = scope.get("methods") or []
    tools = scope.get("tools") or []
    if methods:
        add("**测试方法**：" + "、".join(clean(m, 100) for m in methods))
        add("")
    if tools:
        add("**使用工具**：" + "、".join(clean(t, 100) for t in tools))
        add("")

    add("## 四、漏洞详情")
    add("")
    if not verified:
        add("本次未产生通过证据校验的发现。")
        add("")
    for f in verified:
        sev = str(f.get("severity", "none")).lower()
        add(f"### {clean(f.get('id', '-'), 60)} {clean(f.get('name', '-'), 200)}"
            f"（{SEVERITY_SHORT.get(sev, sev)}）")
        add("")
        add("| 字段 | 内容 |")
        add("|------|------|")
        add(f"| 位置 | {cell(f.get('location', '-'))} |")
        add(f"| 严重程度 | {SEVERITY_LABELS.get(sev, sev)} |")
        add(f"| CVSS | {cell(f.get('cvss', '-'))} |")
        add(f"| OWASP 2021 | {cell(f.get('owasp', '-'))} |")
        add("")
        add("**漏洞描述**")
        add("")
        add(clean(f.get("description", "-")))
        add("")
        add("**证据**")
        add("")
        add(clean(f.get("evidence", "-")))
        add("")
        reproduce = str(f.get("reproduce", "")).strip()
        if reproduce:
            add("**复现步骤（验证性，不含利用链）**")
            add("")
            add(clean(reproduce))
            add("")
        add("**影响分析**")
        add("")
        add(clean(f.get("impact", "-")))
        add("")
        add("**修复建议**")
        add("")
        add(clean(f.get("fix", "-")))
        add("")

    add("## 五、风险矩阵")
    add("")
    add("| 编号 | 严重程度 | 优先级 |")
    add("|------|---------|-------|")
    for f in verified:
        sev = str(f.get("severity", "none")).lower()
        add(f"| {cell(f.get('id', '-'))} | {SEVERITY_LABELS.get(sev, sev)} |"
            f" {PRIORITY.get(sev, 'P3')} |")
    add("")
    add("- P0：立即修复；P1：1–2 周内；P2：下个版本；P3：可选优化。")
    add("")

    add("## 六、附录")
    add("")
    add("**附录 A：待验证发现（无证据或证据不足，未定级）**")
    add("")
    if unverified:
        for f in unverified:
            add(f"- {clean(f.get('name', '-'), 200)}（{cell(f.get('location', '-'))}）— 待验证")
    else:
        add("- 无")
    add("")
    add("**附录 B：脱敏说明**")
    add("")
    add("- 报告中的凭据、Cookie、Token 等敏感字段已按 data-sanitization.md 处理。")
    add("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="security-skill 报告渲染器")
    parser.add_argument("path", help="findings JSON 路径")
    parser.add_argument("-o", "--output", help="输出 Markdown 文件（默认 stdout）")
    parser.add_argument("--strict", action="store_true", help="证据闸门升级为错误")
    args = parser.parse_args()

    try:
        data = load_input(args.path)
    except (FileNotFoundError, ValueError) as e:
        print(f"[ERROR] 无法读取输入: {e}", file=sys.stderr)
        return 1

    errors, warnings = validate(data, strict=args.strict)
    for w in warnings:
        print(f"[WARN]  {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"[ERROR] {e}", file=sys.stderr)
        print("[REFUSED] 校验未通过，拒绝生成报告（闸门 1/2/3）", file=sys.stderr)
        return 1

    report = render(data)
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"[OK] 报告已写入 {args.output}")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
