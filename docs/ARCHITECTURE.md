# Architecture

## Inputs and boundaries

The CLI reads local files and the API accepts file content. Both call `scanner.engine.scan`. The API accepts relative identifiers only and has no endpoint that reads a caller-specified server path. The Streamlit process communicates with FastAPI over HTTP. SQLite belongs to the API process. A CLI-only scan has no persistence side effect.

Terraform uses the pinned python-hcl2 grammar. The same syntax tree yields values, resource lines and direct attribute positions. The pin protects assumptions about that tree. Separate S3 control resources join to a bucket through a direct `bucket = aws_s3_bucket.NAME.id` or `.bucket` reference in the same module directory. References across directories need independent interpretation.

CloudFormation uses a bounded SafeLoader with intrinsic constructors. Short-form tags become symbolic values. Strict JSON decoding preserves JSON scalar semantics and the YAML syntax tree provides positions. Resource-level evidence uses a declaration location, while narrow scalar patches use the actual property position. Dockerfile parsing follows continuations and identifies the final stage and explicit USER declarations.

## Evaluation and persistence

A rule definition supplies severity, context, impact, change, example and confidence. Evaluation counts record candidate checks, including negative outcomes. IAM rules evaluate Allow statements. A single resource can have several distinct findings. A SHA-256-derived fingerprint groups the same rule, relative file and resource across repeated observations. Secret findings include a line anchor. Moving a secret or renaming a file can change its fingerprint.

The engine emits structural descriptions and substitutes detected literals in displayed identifiers. The store writes scan metadata, ordered findings and evaluation counts in a single SQLAlchemy transaction. A failed save rolls back all three. The initial schema is created on first startup. Future changes to a deployed schema require an explicit migration. SQLite fits the local single-process design and supports independent readers.

## Risk model

| Severity | Weight |
|---|---:|
| Critical | 40 |
| High | 16 |
| Medium | 6 |
| Low | 2 |
| Informational | 0 |

After deduplication, weighted points equal the sum of weights. The displayed integer is `round(100 × (1 − exp(−points / 50)))`. An empty scan scores zero. Rounding can produce 100 for a large set of findings. Scores lose resolution at the high end, so the report retains the weighted points and counts. Confidence is reported separately. The model expresses review priority and has no calibrated relationship to incident probability or regulatory compliance.

Rankings count findings per file/resource and rule. History displays the most recent 200 runs in the console. Compare equivalent inputs, regions and scope when evaluating trends. A partial AWS inventory or parse error appears in diagnostics even if there are no findings.

## Remediation decisions

The patch generator accepts a small allowlist of scalar transitions, requires an exact stand-alone source line, and excludes inline comments and neighboring lines. For a JSON document, uncertain expression or multi-resource fix, it generates a separate review-note patch. Replacing an encrypted database or changing a network policy can require a migration and an availability review.
