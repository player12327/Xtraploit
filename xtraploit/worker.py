"""Independent worker process for bounded, replayable evidence checks."""

import asyncio

from .engine import worker
from .store import open_store


def main():
    try:
        asyncio.run(worker(open_store()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
