from dataclasses import asdict
from datetime import datetime, timezone
from itertools import islice
from uuid import uuid4

from aws.client import client_for, session_for
from scanner.engine import fingerprint
from scanner.risk_scoring import summarize
from scanner.rules import CATALOG, assess
from scanner.types import Resource


def inspect(region, services, *, session=None, limit=100):
    from botocore.exceptions import BotoCoreError, ClientError

    session = session or session_for(region)
    findings, diagnostics, counts, files = {}, [], {}, []

    def note(path, message):
        diagnostics.append({"file": path, "message": message})

    def record(rid, resource, triggered, evidence, line=None):
        counts[rid] = counts.get(rid, 0) + 1
        if not triggered:
            return
        key = fingerprint(rid, resource.path, resource.address)
        findings[key] = dict(
            **asdict(CATALOG[rid]),
            fingerprint=key,
            file=resource.path,
            resource=resource.address,
            line=None,
            evidence=evidence,
            patch=None,
        )

    def limited(values, path):
        batch = list(islice(values, limit + 1))
        if len(batch) > limit:
            note(path, f"Inspection capped at {limit} records per inventory operation.")
        return batch[:limit]

    def rows(client, api, key, path, **kwargs):
        pages = client.get_paginator(api).paginate(**kwargs)
        return limited((x for page in pages for x in page.get(key, [])), path)

    for service in dict.fromkeys(services):
        path = f"aws/{region}/{service}"
        files.append(path)

        def resource(kind, name, props):
            return Resource(kind, name, props, path, None, "aws")

        try:
            client = client_for(session, service)
            if service == "s3":
                for b in rows(client, "list_buckets", "Buckets", path):
                    bucket = b["Name"]
                    r = resource("S3Bucket", bucket, {})
                    for rid, api, missing in [
                        ("S3-04", "get_public_access_block", "NoSuchPublicAccessBlockConfiguration"),
                        ("S3-02", "get_bucket_encryption", "ServerSideEncryptionConfigurationNotFoundError"),
                    ]:
                        try:
                            obj = getattr(client, api)(Bucket=bucket)
                            if rid == "S3-04":
                                cfg = obj.get("PublicAccessBlockConfiguration", {})
                                triggered = not all(
                                    cfg.get(k) is True
                                    for k in (
                                        "BlockPublicAcls",
                                        "IgnorePublicAcls",
                                        "BlockPublicPolicy",
                                        "RestrictPublicBuckets",
                                    )
                                )
                            else:
                                triggered = not obj.get("ServerSideEncryptionConfiguration", {}).get("Rules")
                        except ClientError as err:
                            if err.response["Error"]["Code"] != missing:
                                note(path, f"{api} unavailable for {bucket}. Check coverage and permissions.")
                                continue
                            triggered = True
                        record(
                            rid,
                            r,
                            triggered,
                            "Bucket-level control is missing or incomplete in the returned settings.",
                        )
            if service == "ec2":
                for volume in rows(client, "describe_volumes", "Volumes", path):
                    assess(
                        [
                            resource(
                                "aws_ebs_volume", volume["VolumeId"], {"encrypted": volume.get("Encrypted")}
                            )
                        ],
                        record,
                    )
                for group in rows(client, "describe_security_groups", "SecurityGroups", path):
                    props = {}
                    for src, dst in (("IpPermissions", "ingress"), ("IpPermissionsEgress", "egress")):
                        props[dst] = [
                            dict(
                                protocol=v["IpProtocol"],
                                from_port=v.get("FromPort"),
                                to_port=v.get("ToPort"),
                                cidr_blocks=[x.get("CidrIp") for x in v.get("IpRanges", [])],
                                ipv6_cidr_blocks=[x.get("CidrIpv6") for x in v.get("Ipv6Ranges", [])],
                            )
                            for v in group.get(src, [])
                        ]
                    assess([resource("aws_security_group", group["GroupId"], props)], record)
            if service == "rds":
                for db in rows(client, "describe_db_instances", "DBInstances", path):
                    assess([resource("AWS::RDS::DBInstance", db["DBInstanceIdentifier"], db)], record)
            if service == "iam":
                for item in rows(client, "list_policies", "Policies", path, Scope="Local"):
                    try:
                        result = client.get_policy_version(
                            PolicyArn=item["Arn"], VersionId=item["DefaultVersionId"]
                        )
                    except ClientError:
                        note(path, f"Default policy version unavailable for {item['PolicyName']}.")
                        continue
                    assess(
                        [
                            resource(
                                "aws_iam_policy",
                                item["PolicyName"],
                                {"policy": result["PolicyVersion"]["Document"]},
                            )
                        ],
                        record,
                    )
        except (BotoCoreError, ClientError):
            note(path, "Inventory incomplete. Check credentials, endpoint availability and read permissions.")
    ranked = list(findings.values())
    return dict(
        id=str(uuid4()),
        created_at=datetime.now(timezone.utc).isoformat(),
        mode="aws",
        files=files,
        region=region,
        account_scope=False,
        rules_executed=counts,
        findings=ranked,
        summary=summarize(ranked),
        diagnostics=diagnostics,
        limitations=[
            "Read-only snapshot. EC2 and RDS are regional. IAM and S3 inventory are account-wide.",
            f"Up to {limit} entries per inventory operation. IAM coverage includes customer-managed default policy versions only.",
            "No effective permission simulation, account-level S3 overrides, reachability analysis or secret collection.",
        ],
    )
