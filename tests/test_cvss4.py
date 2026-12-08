"""cvss4_score.py 的单元测试：分数、档位与失败路径。"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "skills" / "pentest-risk-rater" / "scripts"))

from cvss4_score import score_vector  # noqa: E402
from validate import severity_band  # noqa: E402

NETWORK_RCE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
LOCAL_LOW = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:P/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"
ALL_NONE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"


def test_known_scores():
    assert score_vector(NETWORK_RCE)["base_score"] == 9.3
    assert score_vector(LOCAL_LOW)["base_score"] == 1.0
    assert score_vector(ALL_NONE)["base_score"] == 0.0


def test_severity_labels_follow_score_bands():
    for vector in (NETWORK_RCE, LOCAL_LOW, ALL_NONE):
        result = score_vector(vector)
        assert result["severity"] == severity_band(result["base_score"])
        assert result["severity_label"]


def test_invalid_vector_exits_with_code_1():
    with pytest.raises(SystemExit) as excinfo:
        score_vector("CVSS:4.0/AV:X")
    assert excinfo.value.code == 1


def test_cli_scores_vectors_from_file(tmp_path):
    vectors = tmp_path / "vectors.txt"
    vectors.write_text(f"{NETWORK_RCE}\n{ALL_NONE}\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable,
         str(ROOT / "skills" / "pentest-risk-rater" / "scripts" / "cvss4_score.py"),
         "-f", str(vectors)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        cwd=ROOT,
    )
    assert result.returncode == 0
    assert "9.3" in result.stdout
    assert "0.0" in result.stdout

