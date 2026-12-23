# HTTP API

Use a bearer Authorization header, JSON bodies with Content-Length up to 65,536 bytes and the exact paths below. GET /api/openapi.json returns the machine-readable endpoint schemas. Authentication is enforced by middleware even where the generated schema omits security metadata. All routes except static dashboard files require authentication.

GET /api/projects returns the principal and authorized projects. Admins create projects via POST /api/projects with a name and a nonempty scope array. Identifiers are exact lowercase labels matching `^[a-z0-9][a-z0-9.-]{0,126}$`. They are never resolved. Use GET /api/projects/1 for a project summary, evidence records, tests and recent audit events.

Append these suffixes to /api/projects/{pid}. Viewers can read assigned projects. Analysts can also mutate them except where admin is specified.

| Method and suffix | Input and effect |
| --- | --- |
| GET /modules | Catalog and plugin JSON schema |
| POST /plugins | Admin installs or upgrades a [manifest](../examples/referrer.json) |
| DELETE /plugins/{id} | Admin removes an installed plugin |
| POST /assets | Upsert a sanitized [capture](../examples/asset.json) by exact target |
| POST /jobs | target and module ID in the module field |
| POST /campaigns | name and checks array of 1–20 job requests, atomic |
| POST /cancel/{id} | Empty JSON object, zero cancels all pending jobs |
| POST /advisories | target, cve, cvss, source, remediation and optional epss, cwe, exploit_listed |
| POST /nvd | target, cve object from an NVD 2.0 record, remediation and optional epss |
| POST /findings/{id} | status of open or resolved |
| POST /lab | enabled boolean, requires app.test in scope |
| POST /simulations | platform, arch and event, requires open lab |
| POST /rules | name, kind, source string, simulation ID in simulation, technique. Requires open lab. |
| DELETE /rules/{id} | Remove a stored test from the current view |
| GET /reports/diff?baseline=1&current=2 | Compare frozen finding status, controls and coverage within one project |
| POST /reports | Empty JSON object freezes a snapshot |
| GET /reports/{id}.{format} | Download json, html, pdf or zip with an X-Report-SHA256 checksum header |

Report comparisons require two existing IDs in increasing order. Readers need
access to the project. Missing IDs return 404 and reversed or identical IDs
return 422. Findings use stable project IDs. Added and missing rows are
separate from resolved and reopened findings. Controls are matched by target,
domain set and catalog version. An unknown observation is distinguished from
a failed control. New or missing scopes and incompatible catalogs appear under
coverage. Counts include changes only. Raw assets, jobs, traffic and source
evidence are excluded from the comparison.

NVD import accepts one inner CVE object and chooses the first base score in the newest available family among v4.0, v3.1 and v3.0. It retains the first recognized CWE and whether an Exploit reference tag was supplied. A missing tag cannot establish absence of public material. EPSS is a supplied probability in [0,1]. Advisory associations require analyst review. Imported scores are never recalculated. Reports place open items first and use base score followed by EPSS. For ordering only, unscored TLS and header reviews use 4 and 1 respectively.

Lab labels are linux, windows or macos with x86_64 or arm64. Events are process_start and callback_simulated. See the [rule grammar](MODULE_DEVELOPMENT.md).

Common errors include 401 for an invalid key, 403 for role or scope denial, 404 for an unknown record, 409 for gate, quota or upgrade conflicts, 413 for oversized requests or reports, 422 for unsupported syntax and 429 for throttling. Retry reads after throttling. Before retrying a write inspect the project to avoid duplicates.
