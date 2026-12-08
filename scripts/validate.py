#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
security-skill 输入校验脚本
校验 findings JSON 的结构完整性与合规性（COMPLIANCE.md 闸门 1/2/3）。

用法：
    python scripts/validate.py                      # 校验默认示例
    python scripts/validate.py path/to/input.json   # 校验指定文件
    python scripts/validate.py --strict  input.json # 高危/严重证据不足也视为错误
    python scripts/validate.py --json    input.json # 机器可读输出（供 CI 使用）

退出码：0 = 通过；1 = 存在错误；2 = 仅存在警告（不阻断，--strict 下警告升级为错误）
"""

import argparse
import json
import re
import sys

SEVERITY_LEVELS = {"none", "low", "medium", "high", "critical"}

# CVSS 4.0 严重程度分档（0.0 / 0.1-3.9 / 4.0-6.9 / 7.0-8.9 / 9.0-10.0）
SEVERITY_BANDS = {
    "none": (0.0, 0.0),
    "low": (0.1, 3.9),
    "medium": (4.0, 6.9),
    "high": (7.0, 8.9),
    "critical": (9.0, 10.0),
}

OWASP_2021 = {"A01", "A02", "A03", "A04", "A05",
              "A06", "A07", "A08", "A09", "A10"}
OWASP_PATTERN = re.compile(r"^A(0[1-9]|10):\d{4}(-.+)?$")

REQUIRED_FINDING_FIELDS = {"id", "name", "location", "severity", "owasp", "evidence"}
REQUIRED_AUTH_FIELDS = {"target", "client", "auth_ref", "test_period"}

# 数据提取型载荷特征（禁止保留，见 data-sanitization.md）。仅作兜底，
# 主防线是 render_report.py 的白名单渲染与字段转义。
DATA_EXFIL_PATTERNS = [
    r"UNION\s+SELECT",
    r"INTO\s+OUTFILE",
    r"INTO\s+DUMPFILE",
    r"LOAD_FILE\s*\(",
    r"pg_read_file\s*\(",
    r"xp_cmdshell",
    r"COPY\s+.*TO\s+PROGRAM",
    r"OOB|out[-_]of[-_]band",
]


def load_input(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def severity_band(score: float) -> str:
    """把 CVSS 分数映射到严重程度档位。"""
    for name, (low, high) in SEVERITY_BANDS.items():
        if low <= score <= high:
            return name
    return "critical" if score > 10.0 else "none"


def _check_finding(idx: int, finding: dict, seen_ids: set,
                   errors: list, warnings: list, strict: bool) -> None:
    prefix = f"findings[{idx}]"

    if not isinstance(finding, dict):
        errors.append(f"{prefix} 不是对象（应为 dict）: {type(finding).__name__}")
        return

    missing = REQUIRED_FINDING_FIELDS - set(finding.keys())
    if missing:
        errors.append(f"{prefix} 缺少字段: {sorted(missing)}")
        return

    if finding["id"] in seen_ids:
        errors.append(f"{prefix} 重复 id: {finding['id']}")
    seen_ids.add(finding["id"])

    sev = str(finding["severity"]).lower()
    if sev not in SEVERITY_LEVELS:
        errors.append(f"{prefix} 非法 severity: {finding['severity']}"
                      f"（应为 {sorted(SEVERITY_LEVELS)}）")

    # 闸门 2：证据强度。高危/严重但证据过短或缺少可追溯数据 → 降级。
    # 默认是警告；--strict 下升级为错误，适合作为发布前的硬闸门。
    if sev in {"high", "critical"}:
        evidence = str(finding.get("evidence", ""))
        ev_lower = evidence.lower()
        has_trace = any(k in ev_lower for k in ("request", "response", "tim", "log"))
        if len(evidence) < 30 or not has_trace:
            message = (f"{prefix} 高危/严重发现但证据较短或缺少可追溯数据"
                       f"（请求/响应/时间差/日志），应降级为待验证（闸门 2）")
            (errors if strict else warnings).append(message)

    # CVSS 分数与严重程度一致性（可选字段，有值才校验）
    if finding.get("cvss") not in (None, ""):
        try:
            cvss = float(finding["cvss"])
        except (TypeError, ValueError):
            errors.append(f"{prefix} CVSS 分数非法: {finding['cvss']}")
        else:
            if not 0.0 <= cvss <= 10.0:
                errors.append(f"{prefix} CVSS 分数越界: {finding['cvss']}")
            elif sev in SEVERITY_LEVELS:
                band = severity_band(cvss)
                if band != sev:
                    message = (f"{prefix} severity={sev} 与 CVSS {cvss}"
                               f"（{band}）不一致")
                    (errors if strict else warnings).append(message)

    # OWASP 映射
    ow = str(finding["owasp"])
    if not OWASP_PATTERN.match(ow) or ow.split(":")[0] not in OWASP_2021:
        errors.append(f"{prefix} OWASP 映射格式非法: {finding['owasp']}"
                      f"（应为 A01~A10:YYYY-xxx）")

    # 闸门 3：红线载荷检测（兜底）
    blob = " ".join(str(finding.get(k, "")) for k in ("evidence", "reproduce", "impact"))
    for pat in DATA_EXFIL_PATTERNS:
        if re.search(pat, blob, re.IGNORECASE):
            errors.append(f"{prefix} 检测到数据提取型载荷特征 '{pat}'（红线：禁止保留）")


def validate(data: dict, strict: bool = False) -> tuple[list[str], list[str]]:
    """返回 (errors, warnings)。strict=True 时部分警告升级为错误。"""
    errors: list[str] = []
    warnings: list[str] = []

    # 闸门 1：授权信息
    if "authorization" not in data:
        errors.append("缺少 authorization 字段（闸门 1：无授权拒绝生成）")
    else:
        auth = data["authorization"]
        if not isinstance(auth, dict):
            errors.append("authorization 不是对象（应为 dict）")
        else:
            missing = REQUIRED_AUTH_FIELDS - set(auth.keys())
            if missing:
                errors.append(f"authorization 缺少字段: {sorted(missing)}")

    # 发现列表
    findings = data.get("findings")
    if not findings or not isinstance(findings, list):
        errors.append("缺少非空的 findings 列表")
        return errors, warnings

    seen_ids: set = set()
    for i, finding in enumerate(findings):
        _check_finding(i, finding, seen_ids, errors, warnings, strict)

    return errors, warnings


def main() -> int:
    parser = argparse.ArgumentParser(description="security-skill findings 校验")
    parser.add_argument(
        "path",
        nargs="?",
        default="skills/pentest-report-generator/examples/input.json",
        help="待校验的 findings JSON",
    )
    parser.add_argument("--strict", action="store_true",
                        help="把证据强度与 severity/CVSS 不一致的警告升级为错误")
    parser.add_argument("--json", action="store_true", help="输出 JSON（供 CI/脚本消费）")
    args = parser.parse_args()

    try:
        data = load_input(args.path)
    except FileNotFoundError:
        print(f"[ERROR] 文件不存在: {args.path}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as e:
        print(f"[ERROR] JSON 解析失败: {e}", file=sys.stderr)
        return 1

    errors, warnings = validate(data, strict=args.strict)

    if args.json:
        print(json.dumps({"path": args.path, "ok": not errors,
                          "errors": errors, "warnings": warnings},
                         ensure_ascii=False, indent=2))
    else:
        for w in warnings:
            print(f"[WARN]  {w}")
        for e in errors:
            print(f"[ERROR] {e}")

    if errors:
        if not args.json:
            print(f"[FAIL] {args.path} 存在 {len(errors)} 处错误")
        return 1
    if warnings:
        if not args.json:
            print(f"[PASS] {args.path} 校验通过（含 {len(warnings)} 条警告）")
        return 2
    if not args.json:
        print(f"[PASS] {args.path} 校验通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
