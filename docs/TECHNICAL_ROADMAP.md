# Roadmap

1. Local alpha — deliver a complete evidence workflow from scope to report, including offline inventory, explicit CVE annotations, rule checks, replayable simulations and CLI parity for common tasks.
2. Pilot — validate with independently collected fixtures, benchmark queue latency and restart behavior, commission a security review and test backup restoration. Add per-user identity, revocation and retention.
3. Team service — move to PostgreSQL and separate workers when needed. Require lease recovery, isolation tests under concurrent writes, externally retained audit records and deployment review before shared hosting.
4. Research integrations — expand vetted intelligence formats, validate detection semantics against upstream engines and build signed catalog distribution. Preserve offline operation.

See QA for delivered scope. No milestone implies support for active exploitation.
