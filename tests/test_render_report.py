"""render_report.py 的单元测试：闸门、脱敏转义与截断。"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from render_report import render  # noqa: E402

EXAMPLE = ROOT / "skills" / "pentest-report-generator" / "examples" / "input.json"


def example_data() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def run_render(path: Path, *extra: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "render_report.py"), str(path), *extra],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        cwd=cwd,
    )


def test_report_has_all_sections():
    report = render(example_data())
    for heading in ("## 一、封面与授权声明", "## 二、执行摘要", "## 三、测试范围与方法",
                    "## 四、漏洞详情", "## 五、风险矩阵", "## 六、附录"):
        assert heading in report
    assert "F-001" in report
    assert "AUTH-2026-001" in report


def test_unverified_finding_moves_to_appendix():
    data = example_data()
    data["findings"][1]["evidence"] = ""  # F-002 无证据
    report = render(data)
    assert "### F-002" not in report
    assert "待验证" in report


def test_high_severity_weak_evidence_moves_to_appendix():
    data = example_data()
    data["findings"][0]["evidence"] = "response looked different"
    report = render(data)
    assert "### F-001" not in report


def test_html_in_user_fields_is_escaped():
    data = example_data()
    data["findings"][2]["description"] = "<script>alert(1)</script>"
    report = render(data)
    assert "<script>" not in report
    assert "&lt;script&gt;" in report


def test_long_fields_are_truncated():
    data = example_data()
    data["findings"][2]["description"] = "A" * 5000
    report = render(data)
    assert "已截断" in report


def test_cli_refuses_invalid_input(tmp_path):
    data = example_data()
    del data["authorization"]
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    result = run_render(path)
    assert result.returncode == 1
    assert "REFUSED" in result.stderr


def test_cli_writes_report_file(tmp_path):
    path = tmp_path / "ok.json"
    path.write_text(json.dumps(example_data(), ensure_ascii=False), encoding="utf-8")
    out = tmp_path / "report.md"
    result = run_render(path, "-o", str(out))
    assert result.returncode == 0
    assert out.exists()
    assert "渗透测试报告" in out.read_text(encoding="utf-8")



def test_example_output_matches_renderer():
    expected = (ROOT / "skills" / "pentest-report-generator" / "examples" / "output.md").read_text(encoding="utf-8")
    assert render(example_data()) == expected

