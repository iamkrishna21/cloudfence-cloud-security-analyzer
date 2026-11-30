import json

import pytest

from scanner.cli import main
from scanner.engine import scan


@pytest.mark.parametrize(
    "path,source",
    [
        ("main.tf", 'variable "db_password" { default = "synthetic-indirect-value" }'),
        (
            "main.yaml",
            "Parameters:\n  DbPassword:\n    Type: String\n    NoEcho: true\n    Default: synthetic-indirect-value\nResources: {}",
        ),
        (
            "task.json",
            '{"Resources":{},"Metadata":{"Environment":[{"Name":"DB_PASSWORD","Value":"synthetic-indirect-value"}]}}',
        ),
    ],
)
def test_sensitive_parameter_defaults(path, source):
    result = scan([(path, source)])
    assert [f["id"] for f in result["findings"]] == ["SEC-02"]
    assert "synthetic-indirect-value" not in json.dumps(result)


def test_sarif_subdirectory_locations(tmp_path):
    folder = tmp_path / "infra"
    folder.mkdir()
    (folder / "Dockerfile").write_text("FROM alpine:latest")
    report = tmp_path / "review.sarif"
    assert main([str(folder), "--format", "sarif", "--sarif-root", str(tmp_path), "--out", str(report)]) == 0
    location = json.loads(report.read_text())["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "infra/Dockerfile"


def test_patch_uses_actual_property_and_drops_comments():
    text = 'resource "aws_db_instance" "db" {\n  publicly_accessible = true  # private annotation\n  lifecycle {\n    publicly_accessible = true\n  }\n}'
    finding = scan([("main.tf", text)])["findings"][0]
    assert finding["id"] == "DATA-03" and finding["patch"] is None


def test_unknown_scope_on_malformed_file_and_no_parse_echo():
    r = scan([("main.tf", 'resource "aws_s3_bucket" "x" {}'), ("bad.json", "{")], True)
    assert "LOG-01" not in r["rules_executed"]
    assert len(r["diagnostics"]) == 1


def test_cli_preserves_original_input(tmp_path):
    source = tmp_path / "Dockerfile"
    source.write_text("FROM alpine:latest")
    assert main([str(tmp_path), "--out", str(source)]) == 2
    assert source.read_text() == "FROM alpine:latest"
