#!/usr/bin/env python3
"""Report successful SSH canary-key authentication to the collector."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

CONFIG_PATH = Path("/etc/ssh-canary/config.json")


def fail(message: str) -> None:
    print(f"ssh-canary-event: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        fail("cannot read valid config at /etc/ssh-canary/config.json")

    if not isinstance(config, dict):
        fail("config must be a JSON object")
    collector_url = config.get("collector_url")
    canary_id = config.get("canary_id")
    ingest_api_key = config.get("ingest_api_key")
    if not all(isinstance(value, str) and value for value in (collector_url, canary_id, ingest_api_key)):
        fail("config requires collector_url, canary_id, and ingest_api_key")

    connection = os.environ.get("SSH_CONNECTION", "").split()
    if len(connection) != 4:
        fail("missing or invalid SSH_CONNECTION from sshd")
    remote_ip, remote_port, local_ip, local_port = connection
    try:
        remote_port_number = int(remote_port)
        local_port_number = int(local_port)
    except ValueError:
        fail("invalid SSH connection ports")

    payload = {
        "canary_id": canary_id,
        "event_type": "ssh_key_authentication",
        "source": remote_ip,
        "metadata": {
            "authentication": "public_key",
            "remote_port": remote_port_number,
            "local_address": local_ip,
            "local_port": local_port_number,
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
    except URLError:
        fail("collector request failed")


if __name__ == "__main__":
    main()
