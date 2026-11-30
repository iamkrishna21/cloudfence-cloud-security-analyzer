import json

import pytest

from scanner.engine import scan
from scanner.rules import CATALOG


@pytest.mark.parametrize("rid", sorted(CATALOG))
def test_vulnerable_rule(rid, vulnerable):
    result = vulnerable
    if rid == "LOG-01":
        result = scan([("main.tf", 'resource "aws_s3_bucket" "data" {}')], account_scope=True)
    finding = next(f for f in result["findings"] if f["id"] == rid)
    for key in (
        "file",
        "resource",
        "severity",
        "evidence",
        "impact",
        "remediation",
        "principle",
        "confidence",
        "example",
    ):
        assert finding[key]
    assert result["rules_executed"][rid] > 0


@pytest.mark.parametrize("rid", sorted(CATALOG))
def test_hardened_rule(rid, secure):
    assert not secure["diagnostics"]
    assert secure["rules_executed"][rid] > 0
    assert all(f["id"] != rid for f in secure["findings"])


def test_secret_payloads_absent_from_reports_and_patches(vulnerable):
    from reports.export import render
    from scanner.remediation import review_patch

    outputs = [render(vulnerable, fmt)[0] for fmt in ("json", "html", "sarif")]
    outputs.extend(review_patch(f) for f in vulnerable["findings"])
    for text in outputs:
        for sentinel in (
            "synthetic-fixture-password",
            "synthetic-service-token-fixture",
            "synthetic-client-secret-fixture",
            "AKIA" + "0" * 16,
        ):
            assert sentinel not in text


def test_stable_deduplication_with_two_rules_on_same_port():
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}
    doc = {
        "Resources": {
            "Ssh": {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [rule, rule]}}
        }
    }

    def run(indent):
        return scan([("main.json", json.dumps(doc, indent=indent))])["findings"]

    a, b = run(2), run(None)
    assert len(a) == len(b) == 1
    assert a[0]["fingerprint"] == b[0]["fingerprint"]
    assert a[0]["line"] > b[0]["line"] == 1


def test_unknown_intrinsics_and_conditional_trust():
    props = {
        "PubliclyAccessible": {"Ref": "IsPublic"},
        "StorageEncrypted": {"Fn::If": ["Encrypt", True, False]},
    }
    doc = {
        "Resources": {
            "Db": {"Type": "AWS::RDS::DBInstance", "Properties": props},
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-demo"}},
                            }
                        ]
                    }
                },
            },
        }
    }
    assert not scan([("main.json", json.dumps(doc))])["findings"]


def test_deny_is_not_a_grant():
    policy = {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}
    template = {
        "Resources": {"P": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"PolicyDocument": policy}}}
    }
    assert not scan([("main.json", json.dumps(template))])["findings"]


def test_bucket_companions_respect_module_directory():
    files = [
        ("a/b.tf", 'resource "aws_s3_bucket" "data" {}'),
        ("b/b.tf", 'resource "aws_s3_bucket" "data" {}'),
        (
            "a/controls.tf",
            'resource "aws_s3_bucket_versioning" "v" { bucket = aws_s3_bucket.data.id\nversioning_configuration { status = "Enabled" } }',
        ),
    ]
    result = scan(files)
    assert [f["file"] for f in result["findings"] if f["id"] == "S3-05"] == ["b/b.tf"]


def test_docker_inherits_internal_stage():
    s = "FROM alpine:3.20 AS builder\nUSER root\nFROM builder\nUSER 10001\n"
    assert scan([("Dockerfile", s)])["findings"] == []


def test_function_and_variable_references_omit_password_finding():
    source = 'resource "aws_db_instance" "db" { password = var.db_password\n publicly_accessible = var.flag }'
    assert scan([("main.tf", source)])["findings"] == []
