import boto3
import pytest
from botocore.stub import Stubber

from aws import inspector


@pytest.fixture
def aws_session():
    return boto3.Session(
        aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1"
    )


def run(monkeypatch, session, client, service):
    monkeypatch.setattr(inspector, "client_for", lambda *args: client)
    return inspector.inspect("us-east-1", [service], session=session)


def test_s3_partial_denial(monkeypatch, aws_session):
    c = aws_session.client("s3")
    with Stubber(c) as stub:
        stub.add_response("list_buckets", {"Buckets": [{"Name": "fixture-bucket"}]})
        stub.add_client_error(
            "get_public_access_block", service_error_code="NoSuchPublicAccessBlockConfiguration"
        )
        stub.add_client_error("get_bucket_encryption", service_error_code="AccessDenied")
        r = run(monkeypatch, aws_session, c, "s3")
        assert {f["id"] for f in r["findings"]} == {"S3-04"}
        assert "S3-02" not in r["rules_executed"]
        assert "get_bucket_encryption" in r["diagnostics"][0]["message"]
        stub.assert_no_pending_responses()


def test_ec2_network_and_disks(monkeypatch, aws_session):
    c = aws_session.client("ec2")
    with Stubber(c) as stub:
        stub.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-demo", "Encrypted": False}]})
        stub.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-demo",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                            }
                        ],
                    }
                ]
            },
        )
        r = run(monkeypatch, aws_session, c, "ec2")
        assert {f["id"] for f in r["findings"]} == {"DATA-01", "NET-01"}
        assert not r["diagnostics"]


def test_rds_paginated(monkeypatch, aws_session):
    c = aws_session.client("rds")
    with Stubber(c) as stub:
        stub.add_response("describe_db_instances", {"DBInstances": [], "Marker": "more"})
        stub.add_response(
            "describe_db_instances",
            {"DBInstances": [{"DBInstanceIdentifier": "orders", "PubliclyAccessible": True}]},
            {"Marker": "more"},
        )
        assert [f["id"] for f in run(monkeypatch, aws_session, c, "rds")["findings"]] == ["DATA-03"]


def test_iam_default_customer_policy(monkeypatch, aws_session):
    c = aws_session.client("iam")
    arn = "arn:aws:iam::000000000000:policy/Fixture"
    with Stubber(c) as stub:
        stub.add_response(
            "list_policies",
            {"Policies": [{"Arn": arn, "PolicyName": "Fixture", "DefaultVersionId": "v1"}]},
            {"Scope": "Local"},
        )
        stub.add_response(
            "get_policy_version",
            {"PolicyVersion": {"Document": '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}'}},
            {"PolicyArn": arn, "VersionId": "v1"},
        )
        assert {f["id"] for f in run(monkeypatch, aws_session, c, "iam")["findings"]} == {
            "IAM-01",
            "IAM-02",
            "IAM-03",
        }


def test_inventory_denied(monkeypatch, aws_session):
    c = aws_session.client("ec2")
    with Stubber(c) as stub:
        stub.add_client_error("describe_volumes", service_error_code="UnauthorizedOperation")
        r = run(monkeypatch, aws_session, c, "ec2")
        assert r["diagnostics"] and not r["findings"]
