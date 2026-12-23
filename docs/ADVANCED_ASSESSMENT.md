# Advanced offline security assessment

This release candidate extends the existing workstation alpha without replacing its
original module registry, job queue, dashboard, reports, authentication or lab.
It does not contact targets or execute code from evidence or plugin manifests.
All targets must belong to the project allowlist.

## Posture assessment

37 opinionated controls cover web, TLS, identity, host, cloud, container,
supply-chain and automotive domains. They are explicit analyst observations,
not automated penetration tests, benchmark compliance certifications or
validated vulnerabilities. Control severity is a review-priority template,
not CVSS or a measured risk score. Evidence must be sanitized.

Input is a JSON document:

- `target`: exact approved identifier.
- `source`: short, non-sensitive description of the evidence source.
- `domains`: one to eight different catalog domains.
- `observations`: mapping of catalog control IDs to true (protection observed),
  false (gap observed), or null (unknown). Missing means unknown as well.
  Keys outside the selected domains and non-boolean values are rejected.

Each record stores its evidence summary, canonical SHA-256 digest, catalog
version, per-control outcome, severity totals and coverage fraction. A digest is
a reproducibility check, not a signature or tamper-proof audit log.
The comparison endpoint requires matching target, domain set and catalog version;
it distinguishes improved/regressed from new/lost evidence. SARIF 2.1.0-form
exports represent unknown evidence as notes, not confirmed defects.

## Component inventory and advisory association

The normalized JSON input accepts explicit, versioned package identifiers
(`pkg:type/name@version` or a namespaced equivalent). Query qualifiers and
fragments are deliberately unsupported. This is a restricted inventory format,
not a full CycloneDX/SPDX parser. Provide canonical, consistently spelled
identifiers from a trusted inventory export; matching is literal and
case-sensitive. Each normalized component may include a license label.
Optional advisory records pair an exact package identifier with a CVE ID,
CVSS score and source. These are supplied by the analyst, not fetched or
independently verified. Exact matches are **candidates**, never proof of
exploitability, affected version ranges or patch status. There is no heuristic
version matching, credential collection, live scanning or automatic exploitation.
Inventory diffs report added/removed versioned identifiers and changed license
labels; a version replacement appears as removal plus addition.

## Local usage

Use the existing installation workflow (`uv sync --locked`, then configure
the key and run `uv run xtraploit serve`). Open the local dashboard and choose
an approved project. The Posture and Components pages provide JSON import,
inspection and comparison downloads. The project's Reports view includes
latest posture snapshots and latest per-target component inventories.

Example CLI commands, run with the project's local API key in the environment:

```sh
uv run xtraploit --project 1 posture catalog
uv run xtraploit --project 1 posture assess examples/posture.json
uv run xtraploit --project 1 posture list
uv run xtraploit --project 1 posture show 1
uv run xtraploit --project 1 --json posture sarif 1 > posture.sarif
uv run xtraploit --project 1 sbom import examples/component-inventory.json
uv run xtraploit --project 1 sbom list
```

After recording two compatible snapshots:

```sh
uv run xtraploit --project 1 --json posture diff 1 2
uv run xtraploit --project 1 --json sbom diff 1 2
```

The files contain entirely synthetic examples; use a project allowing
`app.test` and substitute your own approved, sanitized observations.

## API reference

All endpoints start with `/api/projects/{pid}` and use existing bearer
authentication and project-role enforcement. Viewers can read exports;
analysts/admins can create records. Target scope is checked on writes.

| Method | Path | Result |
|---|---|---|
| GET | /posture/catalog | Versioned control list |
| POST | /posture | Record observations |
| GET | /posture | Summary list |
| GET | /posture/{aid} | Full snapshot |
| GET | /posture/diff?baseline=1&current=2 | Comparison |
| GET | /posture/{aid}/sarif | SARIF document |
| POST | /sboms | Record normalized inventory |
| GET | /sboms | Summary list |
| GET | /sboms/{sid} | Full snapshot |
| GET | /sboms/diff?baseline=1&current=2 | Inventory diff |

Existing project data is read without a database migration; new keys are created
on demand. Limits include 60 posture and 40 component inventories per project,
150 components and 150 advisory records per inventory, 64 KiB API ingress and
the existing total project/report quotas. Existing reports remain readable.

## Validation and limits

The focused unit/API suite validates scope, roles, three-state coverage,
deterministic digests, comparison compatibility, exact inventory association,
JSON/SARIF and HTML/PDF export. Run:

```sh
python -m unittest discover -s tests -p test_advanced_posture.py -v
```

Full protocol coverage, detection parity with complete Sigma/YARA engines,
enterprise deployment, signed catalog distribution, PostgreSQL migration,
independent security audit and performance benchmarking remain future work.
This does not implement operational exploit delivery, remote control,
credential theft or security-control bypass tooling.
