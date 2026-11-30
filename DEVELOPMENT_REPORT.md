# Development report

## Delivery

CloudFence ships a Python static analyzer, a local SQLite-backed API and a ten-view Streamlit dashboard. The same rule metadata, findings and report renderers are used by the CLI, web API and console. The standalone scanner needs no cloud credentials. The optional AWS adapter issues read-only service requests.

## Verification

- 97 local pytest cases passed on Python 3.13.1. Each of the 30 catalog entries has a positive test and a negative test that confirms the rule actually executed.
- Secure and vulnerable sample inputs yielded 0 and 29 findings respectively. A separate complete-inventory fixture triggers the CloudTrail absence check.
- Both sample SARIF documents validated against the SARIF 2.1.0 Draft 7 schema, including the zero-finding case.
- Streamlit AppTest visited all ten pages against an isolated test API. A browser scan using the bundled example reached the saved overview. The README screenshots were captured from a running console.
- SQLite reopen tests verified persistence and absence of a synthetic secret from the database bytes. JSON, HTML, SARIF and patches were checked for the same class of leak.
- Git successfully applied a scalar review patch to a temporary file and the issue disappeared on rescan. A separate guidance patch created its intended review note.
- Real boto3 clients were exercised using Stubber for S3, EC2, RDS and IAM. The suite used no live AWS account.
- Ruff and dependency consistency checks passed. One upstream Starlette warning concerns its HTTPX test-client adapter. It did not affect the tests.
- A local timed suite invocation took 5.01 seconds wall time and 3.96 seconds of measured process CPU. These measurements describe that test invocation only.
- Release directory scanning with Gitleaks returned zero leaks. The intentionally vulnerable examples use synthetic values.

## Public release verification

The repository is public under [iamkrishna21/cloudfence-cloud-security-analyzer](https://github.com/iamkrishna21/cloudfence-cloud-security-analyzer). The hosted Python 3.12 test and scan job passed. The Docker job built both services on Linux, waited for their health probes, and submitted a real scan through the API. [Verified workflow run](https://github.com/iamkrishna21/cloudfence-cloud-security-analyzer/actions/runs/46514096859)

The first container smoke check attempted a request during startup and received a connection reset. Explicit Compose health checks and service readiness dependencies resolved it. The final workflow uploaded SARIF for the secure examples and passed its severity gate. GitHub Code Scanning analysis 2281539083 recorded zero findings and 29 executed rule definitions, with no ingestion error. The account-inventory check was disabled for this directory scan.

## Decisions and limits

The project uses the MIT license. Sample configurations focus on analyzer behavior and require deployment-specific prerequisites. Terraform analysis covers source declarations, direct bucket companion references and simple policy documents. There is no external module execution or AWS permission simulation. AWS credentials remain under the API host's standard credential provider. Static inspection, deployment validation and live effective-permission analysis answer different questions.

The planning baseline was 14 engineering hours. Phase marks, session elapsed time, remaining scope and publication status are in [PROJECT_STATUS.md](PROJECT_STATUS.md). Runner queue time and process CPU should be interpreted separately from hands-on engineering effort.
