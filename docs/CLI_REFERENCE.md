# CLI reference

From the repository, prepend `uv run` to the executable. Global flags go before the group. Set the key in the same environment.

```text
xtraploit --help
xtraploit --show-completion
xtraploit --install-completion
xtraploit version
xtraploit keygen
xtraploit serve
xtraploit doctor
xtraploit config show
xtraploit projects list
xtraploit projects create Training app.test,docs.test
xtraploit --project 1 assets list
xtraploit --project 1 assets import examples/asset.json
xtraploit modules list
xtraploit modules info web.csp
xtraploit plugins install examples/referrer.json
xtraploit plugins list
xtraploit jobs run app.test web.csp
xtraploit --json jobs list
xtraploit jobs cancel 0
xtraploit lab start
xtraploit lab status
xtraploit lab capture
xtraploit lab stop
xtraploit reports list
xtraploit reports create
xtraploit --json reports diff 1 2
xtraploit reports verify xtraploit-1-1.zip --sha256 EXPECTED_DIGEST
```

Run --show-completion from an interactive shell so the CLI can detect it. Completion installation changes the local shell configuration. Key generation emits a raw secret. JSON mode formats successful data commands. Errors go to the terminal with a nonzero exit code. The configuration view omits keys. Doctor verifies authenticated access. Cancel with a job ID or zero for all pending work. Lab start and stop control the project gate. Only capture launches the container. Use the dashboard or API to download reports. Bundle verification works offline without an API key. See the [operator guide](ENTERPRISE_UPGRADE.md#portable-report-bundles) for checksum handling.

A profile selects a loopback port and credential. For example `xtraploit --profile team --json doctor` reads XTRAPLOIT_TEAM_PORT and XTRAPLOIT_TEAM_KEY. The server database and multi-user configuration are separate environment settings. Profiles do not grant privileges.
