# Threat model

CloudFence is intended for a developer reviewing their own files or an authorized CI checkout. The API and dashboard bind to loopback in the documented deployment. There is no authentication, tenant boundary or per-user history isolation. A shared deployment would require authenticated access, authorization, retention controls and resource isolation.

| Boundary | Protection | Residual exposure |
|---|---|---|
| Uploaded source → parser | Relative path validation, count/byte limits, YAML alias refusal, node/depth budgets, safe tag construction | CPU-heavy input and simultaneous scans can consume a local process. HCL expressions are parsed statically. |
| Parser → findings | Controlled evidence strings, literal-secret detection, redaction of detected values in identifiers, source-free persistence | Heuristic detection can miss novel formats. File names, logical identifiers and resource names can themselves be sensitive. |
| Findings → reports | HTML escaping, JSON serialization, URI encoding, scalar-only source patches | Export files disclose infrastructure topology. Review their destination. |
| API host → AWS | Opt-in, standard credential chain, bounded inventories and explicit read methods | The process inherits the profile permissions. A dedicated read-only role reduces impact if the host is compromised. |
| Local disk → other users | Localhost binding and single-user scope | SQLite and report files inherit operating-system access controls. Use an appropriate directory and disk protection. |
| Caller repo → CI | Separate target/analyzer checkouts, no persisted checkout credentials, scanner source selected by trusted workflow inputs | Pin the analyzer revision and reusable workflow. Restrict writes to the workflow and review third-party action upgrades. |

The CLI skips hidden directories, symlink entries and node_modules during directory traversal. The API accepts file content and never fetches a submitted URL. Diagnostics exclude parser exception text because it can quote source. A malformed file retains textual secret checks and records reduced coverage. Static checks cannot evaluate live routes, service control policies or deployment-time parameters.

To remove a local history database, stop the API and remove the configured SQLite database and any journal files in its data directory. Back up any history you need first. The dashboard has no deletion or cloud write controls.
