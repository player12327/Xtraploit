# Architecture

A local analyst workstation is the first deployment target.

```text
Browser ─┐
         ├── FastAPI ── permission + scope policy ── SQLite project records
CLI ─────┘                   │                         │
                             └─ bounded evaluators ────┘
Operator ── Docker (no network) ── fixture evidence ── authorized import
```

Keep the service on loopback. A single worker owns the queue. SQLite transactions serialize mutations and retain the audit trail with project changes. Project scope is an exact set of identifiers. Scope changes require a new project in this iteration. The dashboard uses browser modules and native controls, avoiding a second build pipeline. Polling is sufficient for small studies. The CLI uses the same API. Docker access stays outside the web process.

Design invariants include explicit positive authorization, immutable historical inputs for completed work, versioned manifests, escaped rendering, bounded operations and no network targets. Scale only after measuring lock contention and project sizes.

## Transaction and failure model

The API inserts a job with its rule and evidence copied into the project transaction. A pending index allows the worker to skip idle projects. Every half second it advances one pending job per ready project. A running job is re-evaluated after a restart. Final status, any finding, the ready flag and the audit entry are written together. Evaluation is deterministic and side-effect free. Cancellation changes a queued or running state in a separate serialized transaction. Committed results are never undone by cancellation.

Schema v1 introduced projects and audit events. Schema v2 indexes pending work and derives its initial state from persisted jobs. Report snapshots omit prior reports so growth stays linear in the number of snapshots for a fixed study size. All clients share the same project API. The validation fixture has its own process boundary outside that API.

## Source map

| File | Responsibility |
| --- | --- |
| xtraploit/api.py and store.py | Lifecycle, authentication, policy helpers, migrations and transactions |
| xtraploit/engine.py | Registry, compatibility and job transitions |
| xtraploit/inventory.py | Imported observations, advisory association and resolution |
| xtraploit/lab.py and fixture.py | Simulation gate and isolated one-shot sample |
| xtraploit/detection.py | Synthetic sample creation and restricted test evaluation |
| xtraploit/reporting.py | Frozen exports |
| xtraploit/cli.py and web/ | Local HTTP client and browser interface |
