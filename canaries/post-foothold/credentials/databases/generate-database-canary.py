#!/usr/bin/env python3
"""Generate synthetic PostgreSQL/MySQL credentials and plant database config files."""

from __future__ import annotations

import argparse
import json
import secrets
import string
from pathlib import Path
from urllib.parse import quote


def random_password() -> str:
    alphabet = string.ascii_letters + string.digits + "!#$%&*+-=?@^_"
    return "".join(secrets.choice(alphabet) for _ in range(32))


def private_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def pgpass_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace(":", "\\:")


def planted_content(path: Path, credentials: dict[str, str]) -> str:
    name = path.name.lower()
    username = credentials["username"]
    password = credentials["password"]
    host = credentials["host"]
    database = credentials["database"]
    if name == ".pgpass":
        return ":".join(
            pgpass_escape(value)
            for value in (host, credentials["postgres_port"], database, username, password)
        ) + "\n"
    if name in {".my.cnf", "my.cnf"}:
        return (
            "[client]\n"
            f"host={host}\nport={credentials['mysql_port']}\n"
            f"user={username}\npassword={password}\ndatabase={database}\n"
        )
    if name.endswith(".env") or name == ".env":
        return (
            f"DB_HOST={host}\nDB_NAME={database}\nDB_USER={username}\nDB_PASSWORD={password}\n"
            f"POSTGRES_HOST={host}\nPOSTGRES_PORT={credentials['postgres_port']}\n"
            f"POSTGRES_USER={username}\nPOSTGRES_PASSWORD={password}\nPOSTGRES_DB={database}\n"
            f"MYSQL_HOST={host}\nMYSQL_PORT={credentials['mysql_port']}\n"
            f"MYSQL_USER={username}\nMYSQL_PASSWORD={password}\nMYSQL_DATABASE={database}\n"
        )
    if name.endswith(".json"):
        return json.dumps(credentials, indent=2) + "\n"
    if name.endswith(".toml"):
        return (
            "[database]\n"
            f'host = "{host}"\n'
            f'username = "{username}"\n'
            f'password = "{password}"\n'
            f'database = "{database}"\n'
        )
    return (
        f"postgresql://{quote(username)}:{quote(password)}@{host}:{credentials['postgres_port']}/{database}\n"
        f"mysql://{quote(username)}:{quote(password)}@{host}:{credentials['mysql_port']}/{database}\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("./database-canary-output"))
    parser.add_argument("--location", action="append", type=Path, default=[], help="Exact file to plant")
    parser.add_argument("--username", default=f"canary_{secrets.token_hex(6)}")
    parser.add_argument("--password", default=random_password())
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--database", default="canary")
    parser.add_argument("--postgres-port", default="5432")
    parser.add_argument("--mysql-port", default="3306")
    args = parser.parse_args()

    credentials = {
        "username": args.username,
        "password": args.password,
        "host": args.host,
        "database": args.database,
        "postgres_port": str(args.postgres_port),
        "mysql_port": str(args.mysql_port),
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    args.output_dir.chmod(0o700)
    private_write(args.output_dir / "credentials.json", json.dumps(credentials, indent=2) + "\n")
    for location in args.location:
        private_write(location, planted_content(location, credentials))
    print(
        json.dumps(
            {
                "username": args.username,
                "credentials_file": str(args.output_dir / "credentials.json"),
                "planted_files": [str(path) for path in args.location],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
