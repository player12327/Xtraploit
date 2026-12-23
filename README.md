# Xtraploit

**Offline security evidence review and detection validation · 0.1.0a1**

Start with a list of approved identifiers. Import sanitized captures, run reproducible policy checks and preserve the inputs behind each finding. Test detection ideas with inert events and a benign control. Export the review in JSON, HTML or PDF, or download a [ZIP bundle with offline checksum verification](docs/ENTERPRISE_UPGRADE.md#portable-report-bundles).

This is a workstation alpha. The dashboard and command line share a FastAPI service and SQLite store. The service never contacts the listed assets. Software installation and the optional Docker image pull require access to package registries unless cached locally.

![Xtraploit overview showing a completed four-check campaign on synthetic evidence](docs/dashboard.png)

## First run

Use Python 3.12 and [uv](https://docs.astral.sh/uv/) from the source root. The following examples use Bash. Keep the displayed access key private.

```sh
uv sync --locked
export XTRAPLOIT_KEY="$(uv run xtraploit keygen)"
printf '%s\n' "$XTRAPLOIT_KEY"
uv run xtraploit serve
```

Open **http://127.0.0.1:8765** and paste the key into the local sign-in form. Create a project allowing `app.test`. In Assets, choose **Import evidence** and submit the included synthetic capture. In Campaigns, run the four built-in checks. Use Jobs to inspect evidence and Intelligence to track resolution. Use Reports to freeze and download a review. See the [quickstart](docs/QUICKSTART.md) for the complete lab exercise.

## Windows desktop

With Python 3.14 and uv installed, run `uv sync --locked --python 3.14` once
from the source directory. Double-click **Start-Xtraploit.cmd** to start a
single-user session. When startup succeeds, open http://127.0.0.1:8765 and
paste the private key displayed in that window. Stop with Ctrl+C. Each launch
creates a fresh key and reuses **state/desktop.sqlite** under this checkout.
The launcher ignores inherited PostgreSQL and API principal settings. It
does not install a background service. Use the normal CLI for shared setups.

## Compare frozen reports

In Reports, create a baseline and a later snapshot. Choose **Compare reports**
and download the JSON comparison. The CLI equivalent is
`xtraploit --project 1 --json reports diff 1 2`. Only finding status and
control evidence are compared. Missing data never counts as remediation.
A recorded resolution reflects the project status and requires independent
confirmation. See [API reference](docs/API_REFERENCE.md) for details.

## What ships

- Nineteen dashboard views, keyboard navigation via Ctrl or Command K, contextual help and recent events.
- Exact project allowlists and admin, analyst and viewer roles. No default credential.
- A searchable catalog of header-presence and certificate-renewal checks. Install or upgrade reviewed JSON manifests per project.
- Offline DNS, services, technologies and certificate lifetime supplied by the analyst. Import CVSS, CWE, EPSS and reference metadata for a known CVE. No automated product attribution.
- Campaigns with up to 20 checks, cancellable jobs and inspection of the original evidence and rule.
- A fixed Docker fixture with networking disabled. The studio emits synthetic JSON for process and simulated callback events. Detection tests accept a restricted subset of Sigma JSON and YARA literal rules.
- Project snapshots with severity, remediation, technical evidence, control outcomes and summary counts.
- Advanced offline posture assessment with 37 controls in eight domains, coverage, reproducible evidence digests, snapshot comparisons and SARIF export.
- Normalized software composition inventories, literal package-version advisory association, license summaries and inventory diffs. Advisory candidates are not verified vulnerabilities.

See the [enterprise upgrade guide](docs/ENTERPRISE_UPGRADE.md) for optional PostgreSQL, independent worker processes, UShark integration, signatures, standard inventory adapters, offline triage and non-destructive SQLite backup/recovery.

See the [advanced assessment guide](docs/ADVANCED_ASSESSMENT.md) and [framework comparison](docs/FRAMEWORK_COMPARISON.md).

See [architecture](docs/ARCHITECTURE.md), [reference research](docs/ARCHITECTURE_RESEARCH.md), [security model](docs/SECURITY_MODEL.md), [roadmap](docs/TECHNICAL_ROADMAP.md) and [QA results](docs/QA_REPORT.md). No production deployment or performance advantage has been established.

## Docker

Docker Compose runs the dashboard on loopback, with a named volume. From a shell with the generated key exported, stop the standalone service before switching to Compose.

```sh
export XTRAPLOIT_KEYS="$(python -c 'import os,json; print(json.dumps({"operator":{"role":"admin","token":os.environ["XTRAPLOIT_KEY"]}}))')"
docker compose up --build -d
docker compose ps
docker compose down
```

Run the last command when finished. The container uses a separate database. The lab fixture runs from the host CLI. Never mount a Docker socket into the web service.

## CLI and plugins

With the server active, use another shell with the same key in its environment. Replace 1 with the chosen project ID.

```sh
uv run xtraploit doctor
uv run xtraploit --json projects list
uv run xtraploit --project 1 modules list
uv run xtraploit --project 1 plugins install examples/referrer.json
uv run xtraploit --project 1 jobs run app.test policy.referrer
```

Build a check using the [plugin guide](docs/PLUGIN_DEVELOPMENT.md). Extend trusted operators through normal source review using the [module guide](docs/MODULE_DEVELOPMENT.md).

## Configuration and development

[Installation](docs/INSTALLATION.md) covers roles, secrets, ports and database storage. [CLI reference](docs/CLI_REFERENCE.md) and [API reference](docs/API_REFERENCE.md) describe supported calls. If sign-in fails, check that both shells have the same key and the correct port. See [troubleshooting](docs/TROUBLESHOOTING.md) and [FAQ](docs/FAQ.md).

The browser loads static ES modules from the Python package. No Node build is required. For development use Node 24, Chromium and Docker in addition to Python.

```sh
uv run playwright install chromium
uv run ruff check .
uv run ruff format --check .
uv run mypy xtraploit
node tests/components.mjs
TEST_DOCKER=1 uv run pytest -q
uv run pip-audit --local --skip-editable --progress-spinner off
uv build
```

See [Contributing](CONTRIBUTING.md), [Code of conduct](CODE_OF_CONDUCT.md) and [Security](SECURITY.md). Original project code is available under the [MIT license](LICENSE). The reference study credits Rapid7. Dependencies and the Docker base image retain their own licenses.

