#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
security-skill 输入校验脚本
校验 examples/input.json（或任意发现的 JSON 输入）的结构完整性与合规性。

用法：
    python scripts/validate.py                      # 校验默认示例
    python scripts/validate.py path/to/input.json   # 校验指定文件

退出码：0 = 通过；1 = 存在错误；2 = 存在警告（不阻断）
"""

import json
import re
import sys

SEVERITY_LEVELS = {"none", "low", "medium", "high", "critical"}
OWASP_2021 = {
    "A01", "A02", "A03", "A04", "A05",
    "A06", "A07", "A08", "A09", "A10",
}
REQUIRED_FINDING_FIELDS = {"id", "name", "location", "severity", "owasp", "evidence"}
REQUIRED_AUTH_FIELDS = {"target", "client", "auth_ref", "test_period"}

# 数据提取型载荷特征（禁止保留，见 data-sanitization.md）
DATA_EXFIL_PATTERNS = [
    r"UNION\s+SELECT",
    r"INTO\s+OUTFILE",
    r"LOAD_FILE\s*\(",
    r"xp_cmdshell",
    r"OOB|out[-_]of[-_]band",
]


def load_input(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate(data: dict) -> tuple[list[str], list[str]]:
    """返回 (errors, warnings)"""
    errors, warnings = [], []

    # 授权信息
    if "authorization" not in data:
        errors.append("缺少 authorization 字段（闸门 1：无授权拒绝生成）")
    else:
        auth = data["authorization"]
        missing = REQUIRED_AUTH_FIELDS - set(auth.keys())
        if missing:
            errors.append(f"authorization 缺少字段: {sorted(missing)}")

    # 发现列表
    if "findings" not in data or not isinstance(data["findings"], list) or not data["findings"]:
        errors.append("缺少非空的 findings 列表")
        return errors, warnings

    seen_ids = set()
    for i, f in enumerate(data["findings"]):
        prefix = f"findings[{i}]"
        if not isinstance(f, dict):
            errors.append(f"{prefix} 不是对象（应为 dict）: {type(f).__name__}")
            continue

        missing = REQUIRED_FINDING_FIELDS - set(f.keys())
        if missing:
            errors.append(f"{prefix} 缺少字段: {sorted(missing)}")
            continue

        # ID 唯一
        if f["id"] in seen_ids:
            errors.append(f"{prefix} 重复 id: {f['id']}")
        seen_ids.add(f["id"])

        # 严重程度
        sev = str(f["severity"]).lower()
        if sev not in SEVERITY_LEVELS:
            errors.append(f"{prefix} 非法 severity: {f['severity']}（应为 {sorted(SEVERITY_LEVELS)}）")
        elif sev in {"high", "critical"}:
            # 证据强度检查（闸门 2）
            evidence = str(f.get("evidence", ""))
            ev_lower = evidence.lower()
            has_trace = any(k in ev_lower for k in ("request", "response", "tim", "log"))
            if len(evidence) < 30 or not has_trace:
                warnings.append(
                    f"{prefix} 高危/严重发现但证据较短或缺少可追溯数据（请求/响应/时间差/日志），"
                    f"应降级为待验证（闸门 2）"
                )

        # CVSS 分数（可选：有则校验，缺失由 risk-rater 补分）
        if "cvss" in f and f["cvss"] not in (None, ""):
            try:
                cvss = float(f["cvss"])
                if not 0.0 <= cvss <= 10.0:
                    errors.append(f"{prefix} CVSS 分数越界: {f['cvss']}")
            except (TypeError, ValueError):
                errors.append(f"{prefix} CVSS 分数非法: {f['cvss']}")

        # OWASP 映射
        ow = str(f["owasp"])
        if not re.match(r"^A\d{2}:\d{4}-", ow) or ow.split(":")[0] not in OWASP_2021:
            errors.append(f"{prefix} OWASP 映射格式非法: {f['owasp']}（应为 A01~A10:YYYY-xxx）")

        # 红线载荷检测（数据提取型载荷，见 data-sanitization.md）
        blob = " ".join(str(f.get(k, "")) for k in ("evidence", "reproduce", "impact"))
        for pat in DATA_EXFIL_PATTERNS:
            if re.search(pat, blob, re.IGNORECASE):
                errors.append(f"{prefix} 检测到数据提取型载荷特征 '{pat}'（红线：禁止保留）")

    return errors, warnings


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "skills/pentest-report-generator/examples/input.json"
    try:
        data = load_input(path)
    except FileNotFoundError:
        print(f"[ERROR] 文件不存在: {path}")
        return 1
    except json.JSONDecodeError as e:
        print(f"[ERROR] JSON 解析失败: {e}")
        return 1

    errors, warnings = validate(data)

    for w in warnings:
        print(f"[WARN]  {w}")
    for e in errors:
        print(f"[ERROR] {e}")

    if not errors and not warnings:
        print(f"[PASS] {path} 校验通过")
        return 0
    if not errors:
        print(f"[PASS] {path} 校验通过（含 {len(warnings)} 条警告）")
        return 2
    print(f"[FAIL] {path} 存在 {len(errors)} 处错误")
    return 1


if __name__ == "__main__":
    sys.exit(main())
