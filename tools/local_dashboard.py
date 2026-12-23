"""Single-user launcher for a local-only SQLite dashboard."""

import json
import os
import secrets
from pathlib import Path

import uvicorn


def main():
    root = Path(__file__).resolve().parent.parent
    key = secrets.token_urlsafe(32)
    os.environ.pop("XTRAPLOIT_POSTGRES_DSN", None)
    os.environ["XTRAPLOIT_DB"] = str(root / "state" / "desktop.sqlite")
    os.environ["XTRAPLOIT_KEYS"] = json.dumps(
        {"desktop": {"role": "admin", "token": key}}
    )
    os.environ["XTRAPLOIT_EMBEDDED_WORKER"] = "1"
    print("Open http://127.0.0.1:8765 after the server starts.")
    print("Private access key for this run:", key, flush=True)
    print("Keep this window open. Press Ctrl+C to stop the server.", flush=True)
    uvicorn.run(
        "xtraploit.api:create_app",
        factory=True,
        host="127.0.0.1",
        port=8765,
        proxy_headers=False,
        access_log=False,
    )


if __name__ == "__main__":
    main()
