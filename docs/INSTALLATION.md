# Installation and configuration

Tested on Linux with CPython 3.12 and uv 0.13.9. Choose the [locked source installation](../README.md#first-run) for reproducibility. A built wheel also includes the dashboard. Wheel-only installs resolve dependency ranges independently of the source lock.

| Variable | Behavior |
| --- | --- |
| XTRAPLOIT_KEY | CLI bearer key. The serve command creates a local admin from this key only when XTRAPLOIT_KEYS is unset or empty. |
| XTRAPLOIT_KEYS | JSON object mapping actor names to role, token and optional numeric project IDs. Takes precedence on the server. Required for Compose. |
| XTRAPLOIT_PORT | CLI and standalone server loopback port, default 8765. Compose publishes 8765. |
| XTRAPLOIT_DB | Database file. Default state/research.sqlite relative to startup directory. Compose uses /data/research.sqlite. |

The Python process does not load .env automatically. Prefer environment injection from a local secret manager. Compose can read a local .env, which must remain untracked. Keep tokens out of command arguments and shell history. Use separate generated keys for each principal. Actor names use letters, digits, underscores or hyphens, up to 40 characters. Tokens use URL-safe letters, digits, hyphens and underscores, 32 to 128 characters.

For multiple roles, set three independent keys in the operator's environment and construct the configuration without printing it.

```sh
export XTRAPLOIT_KEY="$(uv run xtraploit keygen)"
export REVIEW_KEY="$(uv run xtraploit keygen)"
export READ_KEY="$(uv run xtraploit keygen)"
export XTRAPLOIT_KEYS="$(python - <<'PY'
import json, os
print(json.dumps({
    "owner": {"role":"admin","token":os.environ["XTRAPLOIT_KEY"]},
    "analyst1": {"role":"analyst","token":os.environ["REVIEW_KEY"],"projects":[1]},
    "reader1": {"role":"viewer","token":os.environ["READ_KEY"],"projects":[1]}
}))
PY
)"
uv run xtraploit serve
```

Create and authorize projects deliberately. IDs in the example grant access to project 1 even if it is created later. Restart to change credentials. Stop the service before copying the database. Keep the backup private and test restoration in a separate directory. Migrations run on startup. A newer schema fails closed. Use a separate database for each server instance. Do not run multiple workers against one database.

For Compose use the [Docker instructions](../README.md#docker). The pinned lab base requires Docker with Linux containers. Pulling it can contact a registry before the isolated process begins. The dashboard itself cannot control Docker.
