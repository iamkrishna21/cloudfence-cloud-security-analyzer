# Security rule reference

Rule IDs are stable across the CLI, API and SARIF. Severity expresses potential impact. Confidence describes evidence in the submitted configuration. See the [architecture](ARCHITECTURE.md) for scoring.

## Storage

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| S3-01 | Bucket ACL grants public access | High | high | A canned ACL grants public read or write access. |
| S3-02 | Bucket encryption setting is implicit | Informational | medium | The submitted bucket has no explicit default encryption configuration. |
| S3-03 | Bucket policy grants unconditioned public access | Critical | high | An Allow statement names a universal principal with no condition. |
| S3-04 | Bucket public access block is incomplete | Medium | medium | One or more public access block settings are disabled or absent from this configuration. |
| S3-05 | Bucket versioning is unconfirmed | Low | medium | The submitted bucket does not declare enabled versioning. |
| S3-06 | Bucket access logging is unconfirmed | Low | medium | No server access logging destination is declared for this bucket. |

## Network

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| NET-01 | SSH reachable from a world CIDR | High | high | An ingress rule permits TCP port 22 from the public IPv4 or IPv6 range. |
| NET-02 | RDP reachable from a world CIDR | High | high | An ingress rule permits TCP port 3389 from a world CIDR. |
| NET-03 | Database port reachable from a world CIDR | High | high | A public TCP rule includes a common database port. |
| NET-04 | Unrestricted inbound protocols | Critical | high | The security group accepts every IP protocol from a world CIDR. |
| NET-05 | Unrestricted outbound protocols | Medium | high | The group explicitly allows every protocol to a world CIDR. |

## IAM

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| IAM-01 | IAM action uses a wildcard | High | high | An Allow statement includes a wildcard action or service action pattern. |
| IAM-02 | IAM resource scope is universal | Medium | medium | An Allow statement uses a universal resource. |
| IAM-03 | Unconditional administrator grant | Critical | high | One unconditional Allow statement grants all actions on all resources. |
| IAM-04 | PassRole has no role restriction | High | high | An unconditional Allow grants iam:PassRole on every resource. |
| IAM-05 | Role trust accepts an unrestricted principal | Critical | high | An unconditional trust statement allows a universal principal. |

## Data

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| DATA-01 | EBS encryption explicitly disabled | High | high | The volume requests unencrypted storage. |
| DATA-02 | RDS storage encryption explicitly disabled | High | high | The database instance explicitly disables storage encryption. |
| DATA-03 | Database requests public accessibility | High | high | The RDS instance requests a publicly accessible endpoint. |
| DATA-04 | Automated database backups disabled | High | high | The backup retention period is zero. |

## Logging

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| LOG-01 | No CloudTrail in declared account inventory | Medium | medium | The caller identified the input as complete account inventory and it contains no trail. |
| LOG-02 | CloudTrail log validation is unconfirmed | Medium | high | The trail does not explicitly enable log file validation. |
| LOG-03 | CloudTrail logging disabled | High | high | The trail explicitly stops log delivery. |
| LOG-04 | Log group has no retention period | Low | medium | The log group declares no expiry period or uses unlimited retention. |

## Secrets

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| SEC-01 | AWS access key identifier in source | Medium | high | A literal resembles a long-term or temporary AWS access key ID. |
| SEC-02 | Password stored as a literal | High | high | A password field contains a literal value. |
| SEC-03 | API token stored as a literal | High | high | A token assignment or recognizable token pattern appears in source. |
| SEC-04 | Credential material embedded in source | High | high | A secret key, client secret or private-key header appears in source. |

## Containers

| ID | Rule | Severity | Confidence | Evidence and interpretation |
|---|---|---|---|---|
| IMG-01 | Final stage explicitly runs as root | Medium | high | The final stage explicitly selects UID zero or root. |
| IMG-02 | Final base image has a floating tag | Low | high | The final external base image uses latest or omits a version. |

## Interpreting borderline results

- S3 controls can be supplied by account defaults or organization policy. Versioning and server access logging are workload decisions. An equivalent data-event trail can satisfy an audit objective.
- Network findings describe configured CIDRs and protocol ranges. Route tables, NACLs and another security group can change actual exposure. The database port list is 1433, 1521, 3306, 5432, 6379 and 27017. All-protocol rules get their own finding in place of several per-port findings.
- Some IAM APIs require Resource: *. Confirm the service authorization reference before narrowing a policy. Boundary policies, SCPs and session policies can reduce effective permissions. Conditional trust is outside the unconditional-trust check.
- EBS and RDS encryption rules flag explicit false values. Omitted or symbolic settings need deployment context. Backup retention rules target an explicit zero.
- The missing-trail rule runs only when the caller asserts complete inventory. A separately managed organization trail can provide coverage.
- Recognized reference syntax and common placeholder markers suppress literal-secret findings. Opaque, split or indirectly constructed credentials can escape detection. Rotate a confirmed exposure even after the source is cleaned.
- Container checks inspect the final stage. An inherited user or an externally managed base image policy may change the security posture. A version tag passes the floating-tag rule even though a digest provides stronger reproducibility.
