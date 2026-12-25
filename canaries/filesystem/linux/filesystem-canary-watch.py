#!/usr/bin/env python3
"""Watch one Linux file for read access and report it to the collector."""

from __future__ import annotations

import ctypes
import json
import os
import select
import struct
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

CONFIG_PATH = Path("/etc/filesystem-canary/config.json")
WATCH_PATH = Path("/srv/filesystem-canary/acquisition-plan.txt")
IN_ACCESS = 0x00000001
EVENT_HEADER = struct.Struct("iIII")
COOLDOWN_SECONDS = 10


def fail(message: str) -> None:
    print(f"filesystem-canary-watch: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def load_config() -> tuple[str, str, str]:
    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        fail(f"cannot read valid config at {CONFIG_PATH}")

    if not isinstance(config, dict):
        fail("config must be a JSON object")
    collector_url = config.get("collector_url")
    canary_id = config.get("canary_id")
    ingest_api_key = config.get("ingest_api_key")
    if not all(isinstance(value, str) and value for value in (collector_url, canary_id, ingest_api_key)):
        fail("config requires collector_url, canary_id, and ingest_api_key")
    if not collector_url.startswith(("https://", "http://")):
        fail("collector_url must use HTTP or HTTPS")
    return collector_url, canary_id, ingest_api_key


def report_access(collector_url: str, canary_id: str, ingest_api_key: str) -> None:
    payload = {
        "canary_id": canary_id,
        "event_type": "filesystem_file_access",
        "metadata": {
            "path": str(WATCH_PATH),
            "trigger": "inotify_IN_ACCESS",
            "contents_recorded": False,
            "reader_process_identified": False,
        },
    }
    request = Request(
        f"{collector_url.rstrip('/')}/api/v1/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Ingest-Key": ingest_api_key},
        method="POST",
    )
    try:
        with urlopen(request, timeout=5) as response:
            if not 200 <= response.status < 300:
                fail(f"collector returned HTTP {response.status}")
    except HTTPError as error:
        fail(f"collector returned HTTP {error.code}")
    except (URLError, TimeoutError) as error:
        fail(f"collector request failed: {error}")


def main() -> None:
    if not WATCH_PATH.is_file() or WATCH_PATH.is_symlink():
        fail(f"expected a regular, non-symlink bait file at {WATCH_PATH}")

    collector_url, canary_id, ingest_api_key = load_config()
    libc = ctypes.CDLL(None, use_errno=True)
    inotify_init1 = libc.inotify_init1
    inotify_init1.argtypes = [ctypes.c_int]
    inotify_init1.restype = ctypes.c_int
    inotify_add_watch = libc.inotify_add_watch
    inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    inotify_add_watch.restype = ctypes.c_int

    fd = inotify_init1(os.O_CLOEXEC)
    if fd < 0:
        fail(f"inotify_init1 failed: {os.strerror(ctypes.get_errno())}")
    try:
        watch_descriptor = inotify_add_watch(fd, os.fsencode(WATCH_PATH), IN_ACCESS)
        if watch_descriptor < 0:
            fail(f"cannot watch {WATCH_PATH}: {os.strerror(ctypes.get_errno())}")

        print(f"Watching {WATCH_PATH} for read access", flush=True)
        last_reported: float | None = None
        while True:
            readable, _, _ = select.select([fd], [], [])
            if not readable:
                continue
            events = os.read(fd, 4096)
            offset = 0
            while offset + EVENT_HEADER.size <= len(events):
                _, mask, _, name_length = EVENT_HEADER.unpack_from(events, offset)
                offset += EVENT_HEADER.size + name_length
                now = time.monotonic()
                if mask & IN_ACCESS and (
                    last_reported is None or now - last_reported >= COOLDOWN_SECONDS
                ):
                    report_access(collector_url, canary_id, ingest_api_key)
                    last_reported = now
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
