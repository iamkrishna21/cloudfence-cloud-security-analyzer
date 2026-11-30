import json
import subprocess

import pytest

from reports.export import render
from scanner.cli import main
from scanner.engine import scan
from scanner.parsers import InputError
from scanner.remediation import review_patch
from scanner.risk_scoring import summarize


@pytest.mark.parametrize(
    "source",
    [
        "Resources: [",
        "Resources: {}\nResources: {}",
        "a: &a [1]\nb: *a",
        "Resources: {A: {Type: AWS::S3::Bucket, Properties: []}}",
    ],
)
def test_parse_diagnostics_are_safe(source):
    result = scan([("bad.yaml", source + '\n# password = "synthetic-bad-parse"')], True)
    assert result["diagnostics"]
    assert "synthetic-bad-parse" not in json.dumps(result)
    assert "LOG-01" not in result["rules_executed"]


@pytest.mark.parametrize(
    "files",
    [
        [],
        [("../a.tf", "")],
        [("/outside.tf", "")],
        [("a.py", "")],
        [("x.tf", ""), ("x.tf", "")],
        [("a.tf", "x" * 262145)],
    ],
)
def test_invalid_submissions(files):
    with pytest.raises(InputError):
        scan(files)


def test_risk_formula_and_bounds():
    def score(severities):
        return summarize(
            [dict(severity=s, file="main.tf", resource="example", id="T", title="Test") for s in severities]
        )

    assert score([])["risk_score"] == 0
    assert score(["Informational"])["risk_score"] == 0
    assert score(["High"])["risk_score"] == 27
    assert score(["Critical", "High"])["weighted_points"] == 56
    assert score(["Critical"] * 100)["risk_score"] == 100


def test_report_shapes_and_html_escaping(vulnerable):
    from copy import deepcopy

    r = deepcopy(vulnerable)
    r["findings"][0]["resource"] = "<i>untrusted</i>"
    html, _ = render(r, "html")
    assert "&lt;i&gt;untrusted" in html and "<i>untrusted" not in html
    sarif = json.loads(render(r, "sarif")[0])["runs"][0]
    assert len(sarif["results"]) == r["summary"]["total"]
    assert {v["id"] for v in sarif["tool"]["driver"]["rules"]} >= {v["ruleId"] for v in sarif["results"]}
    assert json.loads(render(r, "json")[0])["summary"] == r["summary"]


def test_patches_apply_to_copy_only(tmp_path):
    source = (
        "Resources:\n  DB:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      PubliclyAccessible: true\n"
    )
    finding = scan([("db.yaml", source)])["findings"][0]
    path = tmp_path / "db.yaml"
    path.write_text(source)
    subprocess.run(
        ["git", "apply", "--unidiff-zero", "-"],
        input=review_patch(finding),
        text=True,
        cwd=tmp_path,
        check=True,
    )
    assert not scan([("db.yaml", path.read_text())])["findings"]
    assert source.endswith("true\n")
    note = scan([("Dockerfile", "FROM alpine:latest")])["findings"][0]
    subprocess.run(["git", "apply", "-"], input=review_patch(note), text=True, cwd=tmp_path, check=True)
    assert list((tmp_path / ".cloudfence-review").glob("*.md"))


def test_cli_threshold_and_parse_failure(tmp_path):
    f, out = tmp_path / "Dockerfile", tmp_path / "report.sarif"
    f.write_text("FROM alpine:latest")
    assert main([str(f), "--fail-on", "Low", "--out", str(out), "--format", "sarif"]) == 1
    assert json.loads(out.read_text())["version"] == "2.1.0"
    assert main([str(f), "--fail-on", "High", "--out", str(out)]) == 0
    f.write_text("bad")
    assert main([str(f), "--out", str(out)]) == 2


def test_tf_source_location_and_scoped_absence():
    source = '\n\nresource "aws_ebs_volume" "logs" { encrypted = false }'
    result = scan([("infra/main.tf", source)])
    assert result["findings"][0]["line"] == 3
    assert "LOG-01" not in result["rules_executed"]
