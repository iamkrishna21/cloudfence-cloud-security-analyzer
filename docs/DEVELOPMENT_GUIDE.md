# Development guide

Use Python 3.11+ and run commands from the repository root. Install `requirements.txt` for the local product, `requirements-aws.txt` for AWS support, or `requirements-dev.txt` for the complete development environment. Run `python -m pytest` for the offline suite.

## Change a rule

1. Add a permanent rule ID and metadata in `scanner/rules/catalog.py`.
2. Evaluate only the applicable resource and call the rule callback with a Boolean and a safe, structural evidence string. Preserve unknown values when the parser cannot resolve an expression.
3. Add a vulnerable and hardened example. The parameterized tests require every rule to run against a hardened case. Add a focused test for unusual policy, reference or patch behavior.
4. Update the rule reference and any AWS coverage correspondence. A static rule needs separate evidence to qualify for live inspection.

## Reuse the GitHub Actions workflow

Save the following as `.github/workflows/infrastructure-review.yml` in the consuming repository. Set `scan_path` to the configuration directory. Use the same reviewed version for the workflow and scanner source. A full commit SHA pins both references immutably.

```yaml
name: Infrastructure review
on: [push, pull_request]
jobs:
  review:
    permissions:
      contents: read
      security-events: write
    uses: iamkrishna21/cloudfence-cloud-security-analyzer/.github/workflows/cloudfence.yml@v1.0.0
    with:
      scanner_repository: iamkrishna21/cloudfence-cloud-security-analyzer
      scanner_ref: v1.0.0
      scan_path: infra
      fail_on: High
      upload_sarif: true
```

GitHub Code Scanning must be available for SARIF upload, and the event token must have security-events write access. Set `upload_sarif: false` for artifact-only runs. The workflow uploads the ordinary SARIF artifact before enforcing the scan threshold. Relative SARIF locations include the path under the repository root.

The CLI accepts `Critical`, `High`, `Medium`, `Low`, `Informational` or `off` for `--fail-on`. A single finding at or above the chosen severity exits 1. Invalid input, an unreadable file or a parser failure exits 2. A successful scan below threshold exits 0. Diagnostic-only generic YAML/JSON receives secret checks. Scan an intentional directory and keep generated reports outside the input tree.

## Local configuration

| Variable | Default | Purpose |
|---|---|---|
| CLOUDFENCE_DATABASE_URL | sqlite:///./data/cloudfence.sqlite3 | SQLite file on API host |
| CLOUDFENCE_API | http://127.0.0.1:8000 | Dashboard HTTP target |
| CLOUDFENCE_AWS_ENABLED | false | Enables AWS inspection endpoint |
| AWS_PROFILE | Standard AWS SDK selection | Host-side profile selection |

Export environment variables in the launch shell. The supplied .env.example documents the settings. Docker Compose persists its database in the state volume. To change ports locally, pass `--port` to uvicorn, set the dashboard API URL, and pass `--server.port` to Streamlit.
