# Security model

Operators control the local host and Docker daemon. Treat supplied evidence, manifest text, rules and browser input as untrusted. Do not ingest confidential headers or credentials. Never send target traffic. Inventory uses only identifiers expressly listed by the project administrator. Simulations produce inert data. The Docker fixture accepts no user code. Data-only extensions cannot choose a URL, filesystem path, command or permission.

Plan for stolen bearer credentials, cross-project access, injection into reports, rule complexity and queue exhaustion. Restrict tokens by role and project. Keep tokens out of URLs and exports. Require loopback or an externally secured transport. Bound input, reject unknown fields and unsupported syntax, and record project mutations. Keep the lab network disabled and the Docker socket outside the API.

Local filesystem administrators can change data and logs. Use disk encryption and secure backups. Do not rely on this alpha for tenant isolation or regulatory evidence custody. An imported CVE association is an analyst assertion. A synthetic rule hit says nothing about real-world coverage.

## Implemented controls and limits

| Principal | Read | Operate | Administer |
| --- | --- | --- | --- |
| Viewer | Listed projects and their exports | No | No |
| Analyst | Listed projects | Submit evidence, updates, jobs, rules, cancellations, gate changes and reports | No |
| Admin | All | All | Create projects and manage plugins |

The browser keeps a key in runtime memory, clears it on sign-out or reload and sets a 30-minute timer. A copied key remains valid on the server until configuration rotation and restart. There is no cookie or password database. Keep the origin private. The server compares bearer keys in constant time per key and applies an in-process 240-request budget per actor per minute. Invalid credentials share a 20-request budget. A service restart resets counters.

Requests are bounded to 64 KiB for JSON writes. Common authorization, cookie and API-key headers are rejected on import. Scrub all inputs separately. The application cannot identify secrets embedded in other fields. Original evidence is retained in SQLite and may appear in exports. Audit writes share the project transaction. Only the most recent 100 entries are displayed. Denied requests are not retained in the project history.

Limits per project are 100 identifiers, 50 installed plugins, 250 jobs, 200 simulations, 12 reports of at most 300,000 serialized characters each and roughly 4 MB of project JSON including space reserved for pending job completion. Audit storage and project count are not globally capped. Cancellation is cooperative at job boundaries. Stopping the lab gate blocks new simulations. The local fixture is short-lived and independent of the project job queue.

The Docker fixture uses a digest-pinned Python image, separate network namespace with no external interface, read-only root, non-root UID, no capabilities, no-new-privileges, 64 MiB memory, half a CPU, 16 processes and automatic removal. Pulling an image and the Docker daemon are outside this boundary. Host administrators remain trusted.
