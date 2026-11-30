# Read-only AWS inspection

Install `requirements-aws.txt` in the API environment. Use an existing authorized profile. Set the following in the shell starting FastAPI.

```sh
export AWS_PROFILE=cloudfence-audit
export CLOUDFENCE_AWS_ENABLED=true
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Select **Scan Infrastructure → AWS account**, choose the region and services, and start inspection. Environment-based credentials and role credentials work through the standard boto3 chain. Local file scanning has no dependency on boto3 or AWS credentials.

| Inventory | Read permissions | Evaluated controls |
|---|---|---|
| S3, account-wide bucket list | s3:ListAllMyBuckets, s3:GetBucketPublicAccessBlock, s3:GetEncryptionConfiguration | Four bucket-level block flags and presence of returned default encryption rules |
| EC2, selected region | ec2:DescribeVolumes, ec2:DescribeSecurityGroups | Unencrypted EBS, explicit world ingress and egress |
| RDS, selected region | rds:DescribeDBInstances | Public accessibility, disabled encryption, zero backup retention |
| IAM, global | iam:ListPolicies, iam:GetPolicyVersion | Default version of customer-managed policies, wildcard grants and PassRole |

Grant only the listed permissions for the selected services, with resource scoping where the operation supports it. No IAM policy attachment, role trust, inline policy, effective S3 account override or resource modification is performed by this integration. The static IAM analyzer additionally handles supplied role trust and inline policies.

Limit is 100 entries per inventory operation. The inspector handles SDK pagination, signals truncation and distinguishes a missing S3 configuration from denied access. SDK retries are bounded. A denied inventory may leave a service only partially inspected. Check diagnostics before interpreting the score. Tests use botocore Stubber and synthetic credentials and never contact AWS.
