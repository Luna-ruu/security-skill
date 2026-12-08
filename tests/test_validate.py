"""validate.py 的单元测试：覆盖闸门与各条校验规则。"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from validate import severity_band, validate  # noqa: E402

EXAMPLE = ROOT / "skills" / "pentest-report-generator" / "examples" / "input.json"


def example_data() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def run_cli(path: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate.py"), str(path), *extra],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        cwd=ROOT,
    )


def test_example_passes_without_warnings():
    errors, warnings = validate(example_data())
    assert errors == []
    assert warnings == []


def test_missing_authorization_is_blocked():
    data = example_data()
    del data["authorization"]
    errors, _ = validate(data)
    assert any("闸门 1" in e for e in errors)


def test_authorization_missing_field_is_blocked():
    data = example_data()
    del data["authorization"]["auth_ref"]
    errors, _ = validate(data)
    assert any("auth_ref" in e for e in errors)


def test_missing_findings_is_blocked():
    data = example_data()
    data["findings"] = []
    errors, _ = validate(data)
    assert any("findings" in e for e in errors)


def test_duplicate_id_is_blocked():
    data = example_data()
    data["findings"][1]["id"] = data["findings"][0]["id"]
    errors, _ = validate(data)
    assert any("重复 id" in e for e in errors)


def test_invalid_severity_is_blocked():
    data = example_data()
    data["findings"][0]["severity"] = "urgent"
    errors, _ = validate(data)
    assert any("非法 severity" in e for e in errors)


def test_cvss_out_of_range_is_blocked():
    data = example_data()
    data["findings"][0]["cvss"] = "11.2"
    errors, _ = validate(data)
    assert any("越界" in e for e in errors)


def test_severity_cvss_mismatch_warns_then_fails_in_strict_mode():
    data = example_data()
    data["findings"][0]["severity"] = "low"  # 8.7 属于 high
    errors, warnings = validate(data)
    assert not errors
    assert any("不一致" in w for w in warnings)

    strict_errors, _ = validate(data, strict=True)
    assert any("不一致" in e for e in strict_errors)


def test_high_severity_weak_evidence_warns_then_fails_in_strict_mode():
    data = example_data()
    data["findings"][0]["evidence"] = "saw something odd"
    errors, warnings = validate(data)
    assert not errors
    assert any("闸门 2" in w for w in warnings)

    strict_errors, _ = validate(data, strict=True)
    assert any("闸门 2" in e for e in strict_errors)


def test_owasp_format_is_checked():
    data = example_data()
    data["findings"][0]["owasp"] = "Injection"
    errors, _ = validate(data)
    assert any("OWASP" in e for e in errors)


def test_red_line_payload_is_blocked():
    data = example_data()
    data["findings"][0]["evidence"] = (
        "Request: GET /search?q=1 UNION SELECT username,password FROM users"
    )
    errors, _ = validate(data)
    assert any("红线" in e for e in errors)


def test_severity_band_boundaries():
    assert severity_band(0.0) == "none"
    assert severity_band(3.9) == "low"
    assert severity_band(4.0) == "medium"
    assert severity_band(6.9) == "medium"
    assert severity_band(7.0) == "high"
    assert severity_band(8.9) == "high"
    assert severity_band(9.0) == "critical"
    assert severity_band(10.0) == "critical"


def test_cli_exit_code_pass(tmp_path):
    path = tmp_path / "ok.json"
    path.write_text(json.dumps(example_data(), ensure_ascii=False), encoding="utf-8")
    result = run_cli(path)
    assert result.returncode == 0
    assert "[PASS]" in result.stdout


def test_cli_exit_code_fail(tmp_path):
    data = example_data()
    del data["authorization"]
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    result = run_cli(path)
    assert result.returncode == 1
    assert "[FAIL]" in result.stdout


def test_cli_exit_code_warning_only(tmp_path):
    data = example_data()
    data["findings"][0]["severity"] = "low"
    path = tmp_path / "warn.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    result = run_cli(path)
    assert result.returncode == 2
    assert "[PASS]" in result.stdout


def test_cli_json_output_is_parseable(tmp_path):
    path = tmp_path / "ok.json"
    path.write_text(json.dumps(example_data(), ensure_ascii=False), encoding="utf-8")
    result = run_cli(path, "--json")
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    assert payload["errors"] == []

