# Xtraploit / Metasploit architecture comparison

The Metasploit Framework repository is a BSD-3-Clause-licensed primary
framework with separate third-party licenses. It operates a module registry,
jobs, database, protocol libraries and multiple interfaces. Xtraploit is an
independent MIT-licensed evidence-centric workstation tool and does not copy
Metasploit code or claim feature or performance parity.

| Capability area | Metasploit | Xtraploit |
|---|---|---|
| Console/API | Mature interfaces | Existing local CLI and FastAPI API |
| Module and plugin model | Broad module ecosystem | Data-only manifest checks and 37 new fixed controls |
| Data persistence | PostgreSQL framework database | Existing local SQLite, bounded snapshots |
| Task orchestration | Mature jobs and sessions | Existing durable single-worker evidence queue |
| Evidence and reports | Assessment data ecosystem | JSON, HTML, PDF; new posture evidence, component inventory and SARIF |
| Protocol libraries | Extensive | Offline analyst-supplied captures; not protocol parity |
| Adversary simulation | Operational exploit and payload capabilities | Inert synthetic detection events and isolated fixture |
| Credential and post-exploitation features | Broad | Not implemented |
| Software composition | Different framework focus | New normalized component evidence and exact advisory association |
| Posture comparison | Different framework focus | New eight-domain control catalog, coverage and snapshot comparison |
| Automotive | Specialized ecosystem | Evidence control review only; no vehicle connection |
| Multi-user deployment | Different products/configurations | Local alpha only, no validated enterprise deployment |

## Next engineering milestones

1. Run all existing and new tests under the locked environment; collect CI
   results and independent fixture evidence.
2. Address lint and type checking, integration coverage, browser testing,
   accessibility, backup restoration and quota stress tests.
3. Add reviewed standard-format SBOM adapters and offline capture/telemetry
   importers with parser fuzz tests.
4. Implement catalog version migration and signed distribution with a
   documented trust model.
5. Evaluate PostgreSQL persistence, per-user access control, worker lease
   recovery, encrypted artifacts and externally retained audit events.
6. Define measurable goals and run repeatable performance and resource
   benchmarks before claiming production readiness or comparative advantages.

Reference: https://github.com/rapid7/metasploit-framework
