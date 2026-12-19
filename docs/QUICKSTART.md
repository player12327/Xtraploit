# First study

Start the [local server](../README.md#first-run) with a fresh database. All steps use synthetic evidence. In a second shell, read the same key privately with the Bash command below.

```sh
read -rs XTRAPLOIT_KEY
export XTRAPLOIT_KEY
uv run xtraploit doctor
uv run xtraploit projects create Baseline app.test
uv run xtraploit assets import examples/asset.json
uv run xtraploit jobs run app.test web.csp
uv run xtraploit jobs list
```

The default project ID is 1. Supply the correct ID before the command group when using an existing database. A completed job should read **review** because the example headers omit Content-Security-Policy. In the dashboard, select the project and open Intelligence. Inspect the finding, then compare its saved evidence with the current asset.

## Isolated exercise

Only use the included fixture. The capture command replaces the current app.test inventory entry. Historical jobs keep their original copy.

```sh
uv run xtraploit lab start
uv run xtraploit lab capture
uv run xtraploit lab status
```

The CLI runs the pinned image with no container network. The toy WSGI response lacks recommended headers. The fixture checks its runtime restrictions, prints JSON and exits. Docker removes the container. No port is opened. In the dashboard, revisit Assets and run a campaign. Certificate status is **unknown** for this fixture because it contains no certificate observation.

1. In Studio, generate a sample. Choose a platform and architecture as labels.
2. In Detection, choose **Test Sigma**. Review the default marker selection. Supply a technique identifier to exercise the mapping field, for example T1059 as a synthetic label. This exercise does not run or validate that technique.
3. Inspect the positive sample and negative heartbeat. A marker match should pass. A platform-only selection also matches the heartbeat and shows a false positive.
4. In Reports, create a snapshot and download JSON to inspect the exact evidence. Avoid sharing unredacted reports.
5. Stop the gate. Historical results remain accessible.

```sh
uv run xtraploit lab stop
```
