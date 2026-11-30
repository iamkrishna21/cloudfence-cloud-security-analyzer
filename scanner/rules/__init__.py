import json
import re
from collections import defaultdict
from pathlib import PurePosixPath

import hcl2
from lark.exceptions import LarkError

from .catalog import CATALOG as CATALOG


def items(value):
    return value if isinstance(value, list) else ([] if value is None else [value])


def mapping(value):
    return value if isinstance(value, dict) else {}


def first(value):
    return mapping(next(iter(items(value)), {}))


def unknown(value):
    return (isinstance(value, str) and ("${" in value or "{{resolve:" in value)) or (
        isinstance(value, dict) and any(k == "Ref" or str(k).startswith("Fn::") for k in value)
    )


def enabled(value):
    return value is True or value == "true"


def disabled(value):
    return value is False or value == "false"


def policy(value):
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return {}
    try:
        if value.startswith("${jsonencode(") and value.endswith(")}"):
            return mapping(hcl2.loads("doc = " + value[13:-2])["doc"])
        return mapping(json.loads(value))
    except (ValueError, TypeError, KeyError, LarkError):
        return {}


def public_principal(value):
    if isinstance(value, dict):
        value = value.get("AWS")
    return "*" in items(value)


def statements(doc):
    return [
        s for s in items(policy(doc).get("Statement")) if isinstance(s, dict) and s.get("Effect") == "Allow"
    ]


def companions(resources):
    links = defaultdict(dict)
    for r in resources:
        bucket = r.props.get("bucket")
        if r.dialect != "tf" or not isinstance(bucket, str):
            continue
        match = re.fullmatch(r"\$\{aws_s3_bucket\.([\w-]+)\.(?:id|bucket)\}", bucket)
        if match:
            links[(PurePosixPath(r.path).parent, match[1])][r.kind] = r.props
    return links


def storage(r, links, check):
    p = r.props

    def get(kind):
        return links.get((PurePosixPath(r.path).parent, r.name), {}).get("aws_s3_bucket_" + kind, {})

    acl = p.get("AccessControl", get("acl").get("acl", p.get("acl")))
    check(
        "S3-01",
        acl in ("PublicRead", "PublicReadWrite", "public-read", "public-read-write"),
        "Bucket ACL grants public read or write.",
    )
    enc = (
        p.get("BucketEncryption")
        or p.get("server_side_encryption_configuration")
        or get("server_side_encryption_configuration")
    )
    check("S3-02", not enc, "Default encryption declaration absent in submitted bucket configuration.")
    block = p.get("PublicAccessBlockConfiguration", get("public_access_block"))
    keys = (
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        if r.dialect == "cfn"
        else ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
    )
    values = [mapping(block).get(key) for key in keys]
    check(
        "S3-04",
        not unknown(block) and any(v is None or disabled(v) for v in values),
        "At least one of the four public access controls is missing or false.",
    )
    cfg = p.get(
        "VersioningConfiguration", get("versioning").get("versioning_configuration", p.get("versioning"))
    )
    state = first(cfg)
    version = state.get("Status", state.get("status", state.get("enabled")))
    check(
        "S3-05",
        not unknown(cfg) and not unknown(version) and not (version == "Enabled" or enabled(version)),
        "Versioning enabled status is missing or suspended.",
    )
    logging = p.get("LoggingConfiguration") or get("logging") or p.get("logging")
    check("S3-06", not logging, "Bucket access logging destination absent from submitted configuration.")


def network(r, check):
    p = r.props
    if r.kind in {"aws_security_group", "AWS::EC2::SecurityGroup"}:
        ingress = items(p.get("ingress", p.get("SecurityGroupIngress")))
        egress = items(p.get("egress", p.get("SecurityGroupEgress")))
    else:
        direction = p.get("type", r.kind.lower())
        ingress = [p] if isinstance(direction, str) and "ingress" in direction else []
        egress = [p] if isinstance(direction, str) and "egress" in direction else []
    for direction, rules in [("in", ingress), ("out", egress)]:
        for rule in filter(lambda x: isinstance(x, dict), rules):
            cidrs = []
            for key in ("CidrIp", "CidrIpv6", "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
                cidrs.extend(items(rule.get(key)))
            world = any(c in ("0.0.0.0/0", "::/0") for c in cidrs)
            proto = str(rule.get("IpProtocol", rule.get("ip_protocol", rule.get("protocol")))).lower()
            check(
                "NET-04" if direction == "in" else "NET-05",
                world and proto == "-1",
                "World CIDR with every protocol in the "
                + ("ingress" if direction == "in" else "egress")
                + " rule.",
            )
            if direction != "in":
                continue
            start = rule.get("FromPort", rule.get("from_port"))
            end = rule.get("ToPort", rule.get("to_port"))
            for rid, ports in [
                ("NET-01", [22]),
                ("NET-02", [3389]),
                ("NET-03", [1433, 1521, 3306, 5432, 6379, 27017]),
            ]:
                exposed = (
                    world
                    and proto in {"tcp", "6"}
                    and isinstance(start, int)
                    and isinstance(end, int)
                    and any(start <= port <= end for port in ports)
                )
                check(
                    rid,
                    exposed,
                    "World CIDR allows TCP within the configured port range " + f"{start}–{end}."
                    if exposed
                    else "",
                )


def iam(doc, check):
    for s in statements(doc):
        actions = [a.lower() for a in items(s.get("Action")) if isinstance(a, str) and not unknown(a)]
        universal = "*" in items(s.get("Resource"))
        open_scope = universal and not s.get("Condition")
        check("IAM-01", any("*" in a or "?" in a for a in actions), "Allow.Action contains a wildcard.")
        check("IAM-02", universal, "Allow.Resource contains a universal resource.")
        check(
            "IAM-03",
            "*" in actions and open_scope,
            "Allow specifies Action and Resource wildcard without a condition.",
        )
        check(
            "IAM-04",
            "iam:passrole" in actions and open_scope,
            "Allow grants iam:PassRole on all resources without a condition.",
        )


def assess(resources, evaluate):
    links = companions(resources)
    for r in resources:

        def check(rid, result, evidence, line=None):
            evaluate(rid, r, result, evidence, line)

        p, k = r.props, r.kind
        if k in ("aws_s3_bucket", "AWS::S3::Bucket"):
            storage(r, links, check)
        if k in ("aws_s3_bucket_policy", "AWS::S3::BucketPolicy"):
            doc = p.get("PolicyDocument", p.get("policy"))
            check(
                "S3-03",
                any(public_principal(s.get("Principal")) and not s.get("Condition") for s in statements(doc)),
                "Unconditioned Allow statement with universal Principal.",
            )
        if k in (
            "aws_security_group",
            "aws_security_group_rule",
            "aws_vpc_security_group_ingress_rule",
            "aws_vpc_security_group_egress_rule",
            "AWS::EC2::SecurityGroup",
            "AWS::EC2::SecurityGroupIngress",
            "AWS::EC2::SecurityGroupEgress",
        ):
            network(r, check)
        if k in (
            "AWS::IAM::Role",
            "AWS::IAM::Policy",
            "AWS::IAM::ManagedPolicy",
            "AWS::IAM::User",
            "AWS::IAM::Group",
            "aws_iam_role",
            "aws_iam_policy",
            "aws_iam_role_policy",
            "aws_iam_user_policy",
            "aws_iam_group_policy",
        ):
            iam(p.get("PolicyDocument", p.get("policy")), check)
            for inline in items(p.get("Policies", p.get("inline_policy"))):
                iam(mapping(inline).get("PolicyDocument", mapping(inline).get("policy")), check)
            if k in ("AWS::IAM::Role", "aws_iam_role"):
                trust = p.get("AssumeRolePolicyDocument", p.get("assume_role_policy"))
                check(
                    "IAM-05",
                    any(
                        public_principal(s.get("Principal")) and not s.get("Condition")
                        for s in statements(trust)
                    ),
                    "Role trust contains unconditioned universal Principal.",
                )
        if k in ("AWS::EC2::Volume", "aws_ebs_volume"):
            check(
                "DATA-01",
                disabled(p.get("Encrypted", p.get("encrypted"))),
                "Encrypted explicitly set to false.",
            )
        if k in ("AWS::RDS::DBInstance", "aws_db_instance"):
            check(
                "DATA-02",
                disabled(p.get("StorageEncrypted", p.get("storage_encrypted"))),
                "Storage encryption explicitly disabled.",
            )
            check(
                "DATA-03",
                enabled(p.get("PubliclyAccessible", p.get("publicly_accessible"))),
                "Public accessibility explicitly enabled.",
            )
            retention = p.get("BackupRetentionPeriod", p.get("backup_retention_period"))
            check(
                "DATA-04",
                type(retention) is int and retention == 0,
                "Automated backup retention is zero days.",
            )
        if k in ("AWS::CloudTrail::Trail", "aws_cloudtrail"):
            validation = p.get("EnableLogFileValidation", p.get("enable_log_file_validation"))
            check(
                "LOG-02",
                validation is None or disabled(validation),
                "Log file validation is missing or false.",
            )
            check(
                "LOG-03",
                disabled(p.get("IsLogging", p.get("enable_logging"))),
                "Trail delivery explicitly disabled.",
            )
        if k in ("AWS::Logs::LogGroup", "aws_cloudwatch_log_group"):
            days = p.get("RetentionInDays", p.get("retention_in_days"))
            check("LOG-04", days is None or days == 0, "No finite retention period declared.")
        if k == "docker_image":
            instructions = p["instructions"]
            users = [(v, n) for op, v, n in instructions if op == "USER"]
            if users:
                user, line = users[-1]
                check(
                    "IMG-01", user.split(":")[0] in ("0", "root"), "Final USER selects root or UID 0.", line
                )
            parts = [x for x in instructions[0][1].split() if not x.startswith("--")]
            image = parts[0] if parts else ""
            floating = bool(
                image
                and image != "scratch"
                and "$" not in image
                and "@" not in image
                and (image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1])
            )
            check(
                "IMG-02",
                floating and image.lower() not in p.get("stages", []),
                "External final FROM has no fixed version.",
                instructions[0][2],
            )
