# API reference

Run the API on loopback. Swagger UI is available at `/docs` and the machine-readable schema at `/openapi.json`. JSON property names are case-sensitive.

| Method | Path | Behavior |
|---|---|---|
| GET | /health | Status and AWS feature flag |
| GET | /rules | Full rule catalog with descriptions and examples |
| POST | /scan | Submit UTF-8 files, evaluate, persist and return the scan (201) |
| GET | /scan/{scan_id} | Complete stored result |
| GET | /scan/{scan_id}/findings | Ordered findings, optional exact-case severity filter |
| GET | /scan/{scan_id}/summary | Counts, weighted points, risk score and rankings |
| GET | /scan/{scan_id}/report | Download `format=json`, `html` or `sarif` |
| GET | /history | Newest first, `limit=1..200` and nonnegative `offset` |
| POST | /aws/inspect | Optional read-only inventory and persisted result (201) |

## Static review

```json
{"files":[{"path":"infra/main.tf","content":"resource \"aws_ebs_volume\" \"logs\" { encrypted = false }"}],"account_scope":false}
```

A result includes `id`, `created_at` (UTC), `mode`, `files`, `rules_executed`, `diagnostics`, `limitations`, `findings` and `summary`. Resource lines are one-based. A missing location is null. Each finding includes `id` (rule), `fingerprint` (finding identity), `file`, `resource`, `line`, `evidence`, `severity`, `confidence`, `description`, `impact`, `remediation`, `example`, `principle` and an optional scalar `patch`. Rule execution values count applicable evaluations and can exceed the number of resources.

Use `account_scope=true` only for a complete account inventory. The missing-trail check requires at least one parsed infrastructure file and a diagnostic-free scan. A malformed file returns a completed scan with a coverage diagnostic. Duplicate names, invalid extensions, traversal components or size violations return 422. An HTTP request larger than 4 MiB returns 413. A missing scan returns 404.

## AWS inspection

```json
{"region":"us-east-1","services":["s3","ec2","rds","iam"]}
```

Disabled inspection returns 403. Missing SDK or unavailable profile initialization returns 503. Individual AWS read failures produce coverage diagnostics and preserve available results. The caller cannot pass credentials or choose an arbitrary endpoint or host profile.
