#!/usr/bin/env python3
"""Generate and optionally plant a unique synthetic AWS-style credential pair."""

from __future__ import annotations

import argparse
import json
import secrets
import string
import sys
from pathlib import Path


def generate_access_key() -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "AKIA" + "".join(secrets.choice(alphabet) for _ in range(16))


def generate_secret_key() -> str:
    alphabet = string.ascii_letters + string.digits + "/+="
    return "".join(secrets.choice(alphabet) for _ in range(40))


def write_private_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def plant(path: Path, access_key: str, secret_key: str) -> None:
    name = path.name
    if name == "credentials":
        content = (
            "[default]\n"
            f"aws_access_key_id = {access_key}\n"
            f"aws_secret_access_key = {secret_key}\n"
        )
    elif name == "config":
        content = "[default]\nregion = us-east-1\noutput = json\n"
    elif name == ".env" or name.endswith(".env"):
        content = (
            f"AWS_ACCESS_KEY_ID={access_key}\n"
            f"AWS_SECRET_ACCESS_KEY={secret_key}\n"
            "AWS_DEFAULT_REGION=us-east-1\n"
        )
    else:
        content = json.dumps(
            {
                "aws_access_key_id": access_key,
                "aws_secret_access_key": secret_key,
                "region": "us-east-1",
            },
            indent=2,
        ) + "\n"
    write_private_file(path, content)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=Path("./aws-canary-output"))
    parser.add_argument("--location", action="append", type=Path, default=[], help="Exact file to plant")
    parser.add_argument("--access-key")
    parser.add_argument("--secret-key")
    args = parser.parse_args()

    access_key = args.access_key or generate_access_key()
    secret_key = args.secret_key or generate_secret_key()
    if len(access_key) != 20 or not access_key.startswith("AKIA"):
        parser.error("access key must be 20 characters and start with AKIA")
    if len(secret_key) != 40:
        parser.error("secret key must be 40 characters")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    args.output_dir.chmod(0o700)
    pair = {
        "aws_access_key_id": access_key,
        "aws_secret_access_key": secret_key,
        "region": "us-east-1",
    }
    write_private_file(args.output_dir / "credentials.json", json.dumps(pair, indent=2) + "\n")

    for location in args.location:
        plant(location, access_key, secret_key)

    print(json.dumps({"access_key": access_key, "credentials_file": str(args.output_dir / "credentials.json")}))
    print("Secret key written to the credentials file; avoid logging or publishing it.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
