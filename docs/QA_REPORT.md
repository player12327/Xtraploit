# QA report · 0.1.0a1

**Disposition** — Local alpha for synthetic or sanitized evidence. Production readiness and broad comparative performance are unverified.

## Local validation

| Check | Observed result |
| --- | --- |
| TEST_DOCKER=1 CAPTURE=1 uv run pytest -q | 21 passed, 0 failed, 0 skipped. One Starlette warning about future changes to the httpx test client. |
| Browser | Chromium sign-in, project creation, evidence import, filtered catalog, campaign execution, simulation, detection, all navigation categories, command palette, JSON download, mobile overflow check and sign-out passed. The README screenshot came from this run. |
| CLI | Live server and subprocesses covered profiles, key handling, doctor, listings, import, job submission and Docker capture. |
| Policy and persistence | Tests covered missing auth, role and project restrictions, exact scope, rate limits, credential-header rejection, transactional rollback, schema refusal and recovery from a running v1 job. |
| Engine | Manifest compatibility, installation, upgrade, removal, missing inputs, immutable evidence, cancellation, atomic campaign rejection, NVD conversion and synthetic controls passed. |
| Reports | Opened exported PDF in pypdf. Checked HTML escaping and JSON snapshot stability after updates. |
| Docker | Fixture asserted UID, read-only root, loopback only, no effective capabilities and no-new-privileges. Built service image and exercised Compose startup, authenticated doctor, project creation and shutdown. Retained data was readable after restart. |
| Frontend components | Node assertions for escaping, empty data, charts and lists passed. |
| Quality | Ruff lint and format checks, mypy on ten package files and local distribution builds passed. Type checking includes untyped function bodies, without strict mode. |
| Dependency audit | pip-audit reported no known vulnerabilities for installed third-party Python packages. The editable project was excluded. No container image vulnerability scan or independent penetration test. |

## Corrections during validation

- Fixed the inventory regression test to request the canonical route without a trailing slash. Verified mixed-scope campaign rollback.
- Added a missing fixture type annotation and fixed import, collection and logging lint findings.
- Removed an obsolete Node invocation flag. Reran the component checks with Node 24.
- The first audit could not write its home cache. A workspace-local cache worked.
- The first Docker build failed to trust the environment proxy certificate. Rebuilt with the environment CA supplied only as a temporary BuildKit secret. The standard Dockerfile assumes a normally trusted package registry. No custom certificate is bundled.

## Remaining risks

One workstation and one Chromium environment were exercised. No long-running memory profile, load test, browser matrix, external security review, disaster recovery drill or production hosting validation. The database uses bounded JSON documents. A snapshot may exhaust a project's storage budget. Credentials are static until server restart. Audit records are mutable by the host administrator. Detection grammar and synthetic evidence have limited fidelity. Inputs and analyst mappings require review. See [the security model](SECURITY_MODEL.md).

The results above are local. Consult the [quality workflow](https://github.com/player12327/Xtraploit/actions/workflows/quality.yml) for the hosted results on each revision.

## Packaging verification

Repeated the Docker-enabled 21-test suite on a clean Git checkout with the lock file. All 21 passed again. Built the wheel from the source distribution, installed it in a separate virtual environment, checked the version command and instantiated the packaged app. Checked internal Markdown file targets. A pattern check on tracked files found no matching private-key markers or common token prefixes. This check cannot guarantee absence of sensitive material.
