# Advanced offline development milestone

This increment maintains the local SQLite default and adds optional infrastructure.
It is an engineering candidate, not a certified production deployment.

## PostgreSQL and independent workers

The core lockfile remains unchanged. In a dedicated deployment virtual
environment, install the reviewed optional dependencies separately:

```sh
uv sync --locked
uv pip install -r requirements-enterprise.txt
```

Use `uv run --no-sync` with optional dependencies so that the locked-core sync
does not remove them. Resolve, pin and audit the optional dependencies for the
actual platform before a production deployment. Create a dedicated PostgreSQL
database and a least-privileged database owner for this application. Supply a
trusted secret-managed DSN in `XTRAPLOIT_POSTGRES_DSN` (use TLS when remote).
Do not copy real database secrets into command history or Git.

For a stopped local SQLite installation, back up the source first. The migration
is a dry-run unless `--apply` is supplied. It never modifies the SQLite source;
the destination tables must be empty. The destination schema is created only
on apply, and rows and IDs are copied inside one transaction.

```sh
uv run --no-sync xtraploit migrate-postgres state/research.sqlite
# Review counts, confirm a dedicated empty database, and configure its DSN.
uv run --no-sync xtraploit migrate-postgres state/research.sqlite --apply
```

Start the loopback API with `XTRAPLOIT_EMBEDDED_WORKER=0` and run one or more
trusted worker processes with the same database configuration:

```sh
uv run --no-sync xtraploit serve
uv run --no-sync python -m xtraploit.worker
```

Selection and transition of a job are now atomic per project (SQLite write
transaction or PostgreSQL row lock). Checks operate only on immutable evidence
and are cheap, deterministic and replayable: a worker may complete a previously
running check after restart without a separate lease or external side effect.
This is not a general arbitrary-code scheduler. Workers on different hosts
require reachable PostgreSQL; SQLite is only for a local filesystem.

A disposable PostgreSQL test database can be supplied via
`XTRAPLOIT_TEST_POSTGRES_DSN`. The test refuses a nonempty project store; it
never deletes or truncates data. Use a fresh database for each run. No live
PostgreSQL service was available in the authoring environment.

## SQLite backup and recovery

Use a stopped installation, trusted database files and an operator-owned private
directory on a local filesystem supporting hard links. The CLI runs directly
on the machine, without an API key or network access.

```sh
uv run xtraploit backup-sqlite state/research.sqlite backups/research-20261222.sqlite
uv run xtraploit restore-sqlite backups/research-20261222.sqlite state/recovered.sqlite
```

Create the destination directory first. Both commands use SQLite's backup API
rather than copying database bytes, include committed WAL changes, check schema
versions 1/2 and database integrity, and publish a new file only after validation.
Existing destination files and stale sidecars are refused. The commands never
replace the running database. Review the counts, test the recovered database
in isolation, and explicitly change the configured database path only after
stopping the API and workers. A version-1 recovery keeps its original schema
until opened by the normal migration logic. The copy contains the original
project and audit data, is **not encrypted**, and is private to the current
user on POSIX; use restricted access and encrypted storage as appropriate.
This does not replace PostgreSQL's native backup/restore procedures or
point-in-time recovery. Cross-platform recovery validation is still required.

## UltraShark v3.0 RC1 integration

Use the exact documented UShark offline field projection from your approved
capture. Do not import raw packet contents, endpoint addresses, credentials or
names. The following selects only three metadata fields from the decoder:

```sh
./ushark -r approved.pcapng -T json -c 200 \
  -e frame.number -e frame.len -e frame.protocols -o projection.json
```

From the Xtraploit workstation, import the sanitized file (replace the target
with an exact approved identifier):

```sh
uv run xtraploit --project 1 traffic import app.test projection.json
uv run xtraploit --project 1 traffic list
uv run xtraploit --project 1 traffic show 1
```

No child process or live network collector is launched by the application.
The importer accepts at most 500 strictly ordered frames and the existing
64 KiB ingress cap. It stores only frame number, wire length and protocol path
with a projection hash and counts. Truncation, filtering and gaps do not prove
packet loss or compromise. The parser is a field adapter, not a protocol
dissector; full UShark or Wireshark parity is not claimed.

## SBOM standards

Use `xtraploit sbom standard TARGET cyclonedx FILE` or
`xtraploit sbom standard TARGET spdx FILE`. The adapters accept a bounded
subset of CycloneDX JSON top-level components and SPDX 2.x JSON packages with
supported, explicit versioned package URLs. Unsupported identifiers are
counted, duplicates merged conservatively, and nested components are not
traversed. No advisories are fetched; exact advisory associations from the
normalized import remain candidates. This is not complete format conformance.

## Signed manifests

Configure an allowlist of trusted Ed25519 public keys as base64 raw 32-byte keys,
for example via `XTRAPLOIT_TRUSTED_SIGNERS`:

```json
{"reviewer":"<base64 public key>"}
```

Set `XTRAPLOIT_REQUIRE_SIGNED_PLUGINS=1` to refuse new unsigned installs.
Sign an already-reviewed data-only manifest with an operator-owned private PEM
key; keep the private key outside the repository and server:

```sh
uv run --no-sync python -m tools.sign_manifest reviewer examples/referrer.json /secure/reviewer.pem --encrypted > signed.json
uv run --no-sync xtraploit --project 1 plugins install-signed signed.json
```

The signature covers the normalized manifest, with a domain separator.
The API verifies it before installation, rejects unknown signers and modified
content, and records the verified signer. The strict manifest schema still
forbids executable content. Previously installed plugins are not retroactively
verified by signed-only mode. Review/reinstall or remove them; trust changes
and revocation must be managed by the operator. The built-in data-only checks
are unchanged.

## Access and triage

An analyst may have a project-specific viewer downgrade via `project_roles` in
the existing key configuration, e.g. `{"1":"viewer"}`. Project IDs must also
appear in that principal's existing project allowlist. A viewer cannot elevate
to analyst. Admin-only operations still require a global admin. There is no
external IdP, SSO or distributed API rate limiter.

`xtraploit triage review` sorts the latest observed gaps, open findings and
unverified advisory candidates into a deterministic review plan. The priority
is not a validated risk score. `xtraploit triage handoff` returns an anonymized,
bounded model-ready review request without asset identifiers, advisory IDs,
package names or free-text evidence. It makes no external model call and is
not LLM-generated analysis. Review the handoff before sharing it with your
chosen AI service. An optional explicitly approved CLI adapter can request suggestions from
an operator-managed local-only Ollama model. Confirm the model is installed
and does not relay prompts externally; the client uses a fixed loopback URL,
disables proxies and redirects, validates only pseudonym/task classifications,
and bounds response size. Nothing from the model is executed or applied.

```sh
uv run xtraploit --project 1 triage handoff
uv run xtraploit --project 1 triage local-model YOUR_LOCAL_MODEL --approve
```

A mocked loopback response is tested; no real model is installed in the authoring
environment. Model suggestions remain unverified. See the official
[Ollama generate API](https://docs.ollama.com/api/generate).

The dashboard provides Traffic, Triage, standard SBOM
and signed plugin interactions.

## Quality and benchmarking

```sh
python -m unittest discover -s tests -p 'test_enterprise.py' -v
python -m unittest discover -s tests -p 'test_advanced_posture.py' -v
python -m tools.benchmark_offline --iterations 100
```

The benchmark uses synthetic in-memory 37-control and 500-frame inputs and
reports median, maximum elapsed time and traced Python allocations. It does not
evaluate whole-program throughput, network accuracy, concurrent PostgreSQL,
enterprise scalability, or comparative performance. Repeat on the intended
environment. Before deployment, validate optional dependencies, complete the
existing quality workflow, test backups and restoration, independently review
security, and validate monitoring and operating controls.

## Portable report bundles

Freeze a snapshot in Reports and select ZIP. The bundle contains report.json,
report.html, report.pdf and manifest.json. Each file represents the same stored
snapshot. The manifest records byte counts and SHA-256 digests for the three
reports. The JSON file contains the complete frozen snapshot, including the
bounded review queue. The PDF uses escaped characters outside printable ASCII.
Use HTML to read multilingual text. The ZIP contains sensitive project data
in plaintext. Store it in an access-controlled location.

Keep the displayed ZIP checksum separately. For automated downloads the API
returns the same checksum in the X-Report-SHA256 response header. To check a
file offline with a separately retained checksum, use the following command
after replacing EXPECTED_DIGEST with the 64-character value.

```sh
xtraploit reports verify xtraploit-1-1.zip --sha256 EXPECTED_DIGEST
```

A successful check exits with code zero. A failed check exits nonzero. Without
--sha256 the command checks only internal consistency and reports matched=false.
Anyone who can replace the ZIP can also replace its manifest. Keep the expected
digest in a separate trusted record. This is not a digital signature. Verification
accepts only the original, unmodified archive layout up to 8 MiB and never
extracts or executes the contents. Repacking the ZIP will fail verification.

## Dependency and portability checks

The old ReportLab exporter pulled in Pillow, blocking the dependency audit on
commit 0f95e720. The text-only PDF writer now uses the standard library. Both
packages were removed from the core lockfile. The core and enterprise audits
remain mandatory. Track the latest workflow results before deploying.

CI includes focused Python 3.14 checks on Windows and macOS covering CLI startup,
SQLite recovery, PDF and ZIP exports, and project access rules. Ubuntu runs
the full test suite, including Chromium and the Docker fixture, plus a separate
PostgreSQL integration job. Hosted checks do not validate a specific workstation.
