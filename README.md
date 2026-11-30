# CloudFence

**Cloud Infrastructure Security Misconfiguration & Risk Analyzer**

Find security weaknesses before they reach production.

CloudFence reviews Terraform, AWS CloudFormation and Dockerfiles before deployment. Run it against a change in CI, or use the local console to inspect a resource, understand a finding and download a proposed change. The scanner can operate offline after installation.

![Security overview for the bundled vulnerable configuration](docs/overview.jpg)

## Try it locally

Requires Python 3.11 or newer and Git. Run from the repository root.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest
python -m scanner.cli examples/vulnerable --format html --out reports/generated/review.html
python -m scanner.cli examples/secure --fail-on High --format sarif --out reports/generated/secure.sarif
```

Open `reports/generated/review.html` in a browser. The bundled vulnerable fixture produces **29 findings across four files**. The secure fixture produces **zero**. The thirtieth rule checks for a missing CloudTrail trail in a declared complete account inventory. Both fixtures include a trail. These examples are scan fixtures and assume deployment-specific prerequisites.

Start the API in one terminal and the dashboard in another, using the same virtual environment in both.

```sh
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```sh
python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
```

Open [the dashboard](http://127.0.0.1:8501). Choose **Scan Infrastructure → Bundled examples → vulnerable → Run security scan → Open overview**. Findings Explorer filters by severity, file, resource or rule. Remediation Center downloads a review patch. Scan History plots scores from saved runs. Changing `CLOUDFENCE_API` on the dashboard process points it at another local API port.

For Docker, run `docker compose up --build`. The two services bind to localhost and the API keeps SQLite in a named volume. Use `docker compose down` to stop them.

## What it checks

| Area | Checks |
|---|---|
| S3 storage | Public ACL and bucket policy, explicit encryption, four public access controls, versioning, access logging |
| Network | World IPv4/IPv6 ingress for SSH, RDP and database ports, all-protocol ingress and egress |
| IAM | Wildcard actions or resources, unconditional administrator grants, unrestricted PassRole and role trust |
| Data | EBS and RDS encryption explicitly disabled, public RDS endpoints, zero backup retention |
| Logging | Scoped CloudTrail presence, trail validation and delivery, log retention |
| Secrets | AWS key identifiers, password literals, tokens and credential material |
| Containers | Explicit root user and floating final base image |

Each finding carries a stable rule ID, resource identity, confidence, safe evidence, impact, remediation example and security principle. Each of the 30 rules has a positive and a negative regression case. [Rule catalog and interpretation](docs/SECURITY_RULES.md)

## How a review flows

```mermaid
flowchart LR
  F[HCL / YAML / JSON / Dockerfile] --> P[Parsers and secret detection]
  P --> R[Configuration rules]
  A[Optional AWS read APIs] --> R
  R --> S[Deduplication and risk score]
  S --> C[CLI reports and CI gate]
  S --> D[FastAPI and SQLite]
  D --> U[Streamlit console]
  D --> E[HTML / JSON / SARIF exports]
```

One High finding scores 27/100. Five High findings score 80/100. Scores describe the findings observed under the submitted scope. CI gates on the highest finding severity, independently of the numeric score. [Architecture and scoring](docs/ARCHITECTURE.md)

## API example

```sh
curl -sS http://127.0.0.1:8000/scan \
  -H 'Content-Type: application/json' \
  -d '{"files":[{"path":"Dockerfile","content":"FROM alpine:latest\nUSER root\n"}]}'
```

The response contains a scan UUID. Use it with `GET /scan/{scan_id}/report?format=sarif` or inspect past runs with `GET /history`. Interactive Swagger documentation runs at `http://127.0.0.1:8000/docs`. [API reference](docs/API_DOCUMENTATION.md)

## Remediation

![Reviewing a final-stage image finding in the remediation center](docs/remediation.jpg)

For supported standalone Boolean and retention fields, CloudFence emits a source-located unified diff. For changes requiring policy or architecture decisions, the download creates a Markdown review note containing a secure reference fragment. Preview edits with `git apply --check --unidiff-zero change.patch` and review the resulting infrastructure plan. The scanner never applies patches.

## CI and AWS inspection

The reusable workflow runs the tests, scans the caller's infrastructure directory, writes SARIF and applies a configurable threshold. Code Scanning upload is opt-in. The repository's own CI also builds and smoke-tests both Docker services. [Workflow setup](docs/DEVELOPMENT_GUIDE.md#reuse-the-github-actions-workflow)

AWS inspection uses the API process's standard boto3 credential chain. Enable it explicitly and select services on the scan page. The dashboard has no credential-entry field. [AWS scope, setup and permissions](docs/AWS_INSPECTION.md)

## Operating limits

The API is a single-user, local service. It accepts up to 100 UTF-8 files, 256 KiB per file and 2 MiB per scan. Dynamic expressions, modules, deployment defaults and organization policies can change effective behavior. Secret checks recognize defined patterns. Reading scan diagnostics is part of interpreting a zero-finding result. [Threat model](docs/THREAT_MODEL.md)

Useful follow-up work includes Terraform plan JSON, effective AWS account-level S3 controls and history comparisons scoped to an explicitly identified repository and environment. [Developer guide](docs/DEVELOPMENT_GUIDE.md) · [Development report](DEVELOPMENT_REPORT.md) · [Project tracker](PROJECT_STATUS.md) · [15 technical interview questions](docs/INTERVIEW.md)
