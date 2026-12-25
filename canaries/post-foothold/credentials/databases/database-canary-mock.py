#!/usr/bin/env python3
"""Minimal PostgreSQL and MySQL wire-protocol canaries; never connects to a real database."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import socketserver
import struct
import sys
import threading
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def required_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def report(event_type: str, metadata: dict[str, object], source: str) -> None:
    payload = {
        "canary_id": os.environ["CANARY_ID"],
        "event_type": event_type,
        "source": source,
        "metadata": metadata,
    }
    request = Request(
        os.environ["COLLECTOR_URL"].rstrip("/") + "/api/v1/events",
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "X-Ingest-Key": os.environ["INGEST_API_KEY"],
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=5) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError(f"collector returned HTTP {response.status}")
    except (HTTPError, URLError, TimeoutError, RuntimeError) as error:
        sys.stderr.write(f"database-canary: collector report failed: {error}\n")


def classify_query(query: str) -> str:
    stripped = query.lstrip()
    while stripped.startswith("--"):
        _, separator, stripped = stripped.partition("\n")
        if not separator:
            return "UNKNOWN"
        stripped = stripped.lstrip()
    return stripped.split(None, 1)[0].rstrip(";").upper() if stripped else "EMPTY"


def read_exact(sock: socket.socket, size: int) -> bytes:
    parts = bytearray()
    while len(parts) < size:
        chunk = sock.recv(size - len(parts))
        if not chunk:
            raise ConnectionError("client disconnected")
        parts.extend(chunk)
    return bytes(parts)


def pg_send(sock: socket.socket, message_type: bytes, payload: bytes) -> None:
    sock.sendall(message_type + struct.pack("!I", len(payload) + 4) + payload)


def pg_read_message(sock: socket.socket) -> tuple[bytes, bytes]:
    message_type = read_exact(sock, 1)
    length = struct.unpack("!I", read_exact(sock, 4))[0]
    if length < 4 or length > 16 * 1024 * 1024:
        raise ConnectionError("invalid PostgreSQL message length")
    return message_type, read_exact(sock, length - 4)


def pg_error(sock: socket.socket, code: str, message: str) -> None:
    pg_send(sock, b"E", b"SERROR\x00C" + code.encode() + b"\x00M" + message.encode() + b"\x00\x00")


def pg_startup(sock: socket.socket) -> dict[str, str]:
    while True:
        length = struct.unpack("!I", read_exact(sock, 4))[0]
        if length < 8 or length > 16 * 1024 * 1024:
            raise ConnectionError("invalid PostgreSQL startup packet")
        packet = read_exact(sock, length - 4)
        protocol = struct.unpack("!I", packet[:4])[0]
        if protocol in {80877103, 80877104}:
            sock.sendall(b"N")
            continue
        if protocol != 196608:
            raise ConnectionError("unsupported PostgreSQL protocol")
        values = packet[4:].split(b"\x00")
        return {
            values[index].decode("utf-8", "replace"): values[index + 1].decode("utf-8", "replace")
            for index in range(0, len(values) - 1, 2)
            if values[index]
        }


def pg_command_complete(sock: socket.socket, tag: str) -> None:
    pg_send(sock, b"C", tag.encode() + b"\x00")


def pg_row_description(sock: socket.socket) -> None:
    column = (
        b"canary_result\x00"
        + struct.pack("!IhIhih", 0, 0, 23, 4, -1, 0)
    )
    pg_send(sock, b"T", struct.pack("!H", 1) + column)


def pg_data_row(sock: socket.socket) -> None:
    pg_send(sock, b"D", struct.pack("!Hi", 1, 1) + b"1")


def pg_send_query_result(sock: socket.socket, query: str) -> None:
    command = classify_query(query)
    if command == "SELECT":
        pg_row_description(sock)
        pg_data_row(sock)
    pg_command_complete(
        sock,
        f"{command} 1" if command == "SELECT" else (
            f"{command} 0" if command in {"UPDATE", "DELETE", "FETCH"} else command
        ),
    )


class PostgresHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock = self.request
        sock.settimeout(15)
        username = ""
        database = ""
        try:
            startup = pg_startup(sock)
            username = startup.get("user", "")
            database = startup.get("database", "")
            pg_send(sock, b"R", struct.pack("!I", 3))
            message_type, payload = pg_read_message(sock)
            password = payload[:-1].decode("utf-8", "replace") if message_type == b"p" else ""
            valid = (
                message_type == b"p"
                and username == os.environ["DB_CANARY_USERNAME"]
                and hmac.compare_digest(password, os.environ["DB_CANARY_PASSWORD"])
            )
            report(
                "database_authentication",
                {
                    "database_system": "postgresql",
                    "username": username[:128],
                    "database": database[:128],
                    "authenticated": valid,
                },
                self.client_address[0],
            )
            if not valid:
                pg_error(sock, "28P01", "password authentication failed")
                return

            pg_send(sock, b"R", struct.pack("!I", 0))
            for key, value in ((b"server_version", b"16.0"), (b"client_encoding", b"UTF8")):
                pg_send(sock, b"S", key + b"\x00" + value + b"\x00")
            pg_send(sock, b"K", struct.pack("!II", 1, 1))
            pg_send(sock, b"Z", b"I")

            statements: dict[bytes, str] = {}
            portals: dict[bytes, str] = {}
            while True:
                message_type, payload = pg_read_message(sock)
                if message_type == b"X":
                    return
                if message_type == b"Q":
                    query = payload.split(b"\x00", 1)[0].decode("utf-8", "replace")
                    self.record_query(query, username, database)
                    pg_send_query_result(sock, query)
                    pg_send(sock, b"Z", b"I")
                elif message_type == b"P":
                    statement, _, rest = payload.partition(b"\x00")
                    query = rest.split(b"\x00", 1)[0].decode("utf-8", "replace")
                    statements[statement] = query
                    pg_send(sock, b"1", b"")
                elif message_type == b"B":
                    portal, _, rest = payload.partition(b"\x00")
                    statement = rest.split(b"\x00", 1)[0]
                    portals[portal] = statements.get(statement, "")
                    pg_send(sock, b"2", b"")
                elif message_type == b"D":
                    target_type = payload[:1]
                    target_name = payload[1:].split(b"\x00", 1)[0]
                    query = (
                        statements.get(target_name, "")
                        if target_type == b"S"
                        else portals.get(target_name, "")
                    )
                    if target_type == b"S":
                        pg_send(sock, b"t", struct.pack("!H", 0))
                    if classify_query(query) == "SELECT":
                        pg_row_description(sock)
                    else:
                        pg_send(sock, b"n", b"")
                elif message_type == b"E":
                    portal = payload.split(b"\x00", 1)[0]
                    query = portals.get(portal, "")
                    self.record_query(query, username, database)
                    pg_send_query_result(sock, query)
                elif message_type == b"S":
                    pg_send(sock, b"Z", b"I")
                elif message_type == b"H":
                    continue
                elif message_type == b"C":
                    continue
                else:
                    pg_error(sock, "0A000", "unsupported PostgreSQL message")
                    return
        except (ConnectionError, OSError, ValueError, struct.error):
            return

    def record_query(self, query: str, username: str, database: str) -> None:
        report(
            "database_operation",
            {
                "database_system": "postgresql",
                "username": username[:128],
                "database": database[:128],
                "operation": classify_query(query),
                "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
                "query_length": len(query),
                "query_recorded": False,
            },
            self.client_address[0],
        )


def mysql_packet(sock: socket.socket) -> tuple[int, bytes]:
    header = read_exact(sock, 4)
    length = int.from_bytes(header[:3], "little")
    return header[3], read_exact(sock, length)


def mysql_send(sock: socket.socket, sequence: int, payload: bytes) -> None:
    sock.sendall(len(payload).to_bytes(3, "little") + bytes((sequence,)) + payload)


def mysql_lenenc(value: int) -> bytes:
    if value < 251:
        return bytes((value,))
    if value < 65536:
        return b"\xfc" + value.to_bytes(2, "little")
    return b"\xfd" + value.to_bytes(3, "little")


def mysql_cstring(payload: bytes, offset: int) -> tuple[bytes, int]:
    end = payload.find(b"\x00", offset)
    if end < 0:
        raise ValueError("unterminated MySQL string")
    return payload[offset:end], end + 1


def mysql_scramble(password: str, salt: bytes) -> bytes:
    first = hashlib.sha1(password.encode()).digest()
    second = hashlib.sha1(first).digest()
    third = hashlib.sha1(salt + second).digest()
    return bytes(a ^ b for a, b in zip(first, third))


def mysql_ok(sock: socket.socket, sequence: int = 1) -> None:
    mysql_send(sock, sequence, b"\x00\x00\x00\x02\x00\x00\x00")


def mysql_error(sock: socket.socket, message: str, sequence: int = 2) -> None:
    mysql_send(sock, sequence, b"\xff\x15\x04#28000" + message.encode()[:200])


def mysql_column(name: bytes) -> bytes:
    fields = (b"def", b"", b"", b"", name, name)
    payload = b"".join(mysql_lenenc(len(field)) + field for field in fields)
    return (
        payload
        + b"\x0c"
        + (33).to_bytes(2, "little")
        + (1024).to_bytes(4, "little")
        + b"\xfd\x00\x00\x00\x00\x00"
    )


class MySQLHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock = self.request
        sock.settimeout(15)
        salt = os.urandom(20)
        capabilities = 0x00000200 | 0x00008000 | 0x00080000 | 0x00000008
        greeting = (
            b"\x0a"
            + b"8.0.36-canary\x00"
            + struct.pack("<I", 1)
            + salt[:8]
            + b"\x00"
            + struct.pack("<H", capabilities & 0xFFFF)
            + b"\x21"
            + b"\x02\x00"
            + struct.pack("<H", capabilities >> 16)
            + b"\x15"
            + (b"\x00" * 10)
            + salt[8:]
            + b"\x00"
            + b"mysql_native_password\x00"
        )
        username = ""
        database = ""
        try:
            mysql_send(sock, 0, greeting)
            _, response = mysql_packet(sock)
            if len(response) < 32:
                return
            client_caps = struct.unpack_from("<I", response)[0]
            offset = 32
            username_raw, offset = mysql_cstring(response, offset)
            username = username_raw.decode("utf-8", "replace")
            if client_caps & 0x00200000:
                length = response[offset]
                offset += 1
                auth = response[offset : offset + length]
                offset += length
            elif client_caps & 0x00008000:
                length = response[offset]
                offset += 1
                auth = response[offset : offset + length]
                offset += length
            else:
                auth, offset = mysql_cstring(response, offset)
            if client_caps & 0x00000008 and offset < len(response):
                database_raw, _ = mysql_cstring(response, offset)
                database = database_raw.decode("utf-8", "replace")

            expected_user = os.environ["DB_CANARY_USERNAME"]
            valid = username == expected_user and hmac.compare_digest(
                auth, mysql_scramble(os.environ["DB_CANARY_PASSWORD"], salt)
            )
            report(
                "database_authentication",
                {
                    "database_system": "mysql",
                    "username": username[:128],
                    "database": database[:128],
                    "authenticated": valid,
                },
                self.client_address[0],
            )
            if not valid:
                mysql_error(sock, "Access denied for canary user")
                return
            mysql_ok(sock)

            while True:
                sequence, packet = mysql_packet(sock)
                if not packet:
                    return
                command, body = packet[0], packet[1:]
                if command == 0x01:
                    return
                if command == 0x0E:
                    mysql_ok(sock, sequence + 1)
                    continue
                if command == 0x03:
                    query = body.decode("utf-8", "replace")
                    self.record_query(query, username, database)
                    operation = classify_query(query)
                    if operation in {"SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"}:
                        mysql_send(sock, sequence + 1, b"\x01")
                        mysql_send(sock, sequence + 2, mysql_column(b"canary_result"))
                        mysql_send(sock, sequence + 3, b"\xfe\x00\x00\x02\x00")
                        mysql_send(sock, sequence + 4, b"\xfe\x00\x00\x02\x00")
                    else:
                        mysql_ok(sock, sequence + 1)
                    continue
                mysql_error(sock, "Unsupported canary command", sequence + 1)
        except (ConnectionError, OSError, ValueError, IndexError, struct.error):
            return

    def record_query(self, query: str, username: str, database: str) -> None:
        report(
            "database_operation",
            {
                "database_system": "mysql",
                "username": username[:128],
                "database": database[:128],
                "operation": classify_query(query),
                "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
                "query_length": len(query),
                "query_recorded": False,
            },
            self.client_address[0],
        )


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    try:
        required_env("DB_CANARY_USERNAME")
        required_env("DB_CANARY_PASSWORD")
        required_env("COLLECTOR_URL")
        required_env("CANARY_ID")
        required_env("INGEST_API_KEY")
        host = os.getenv("BIND_HOST", "0.0.0.0")
        pg_port = int(os.getenv("POSTGRES_PORT", "5432"))
        mysql_port = int(os.getenv("MYSQL_PORT", "3306"))
    except (RuntimeError, ValueError) as error:
        print(f"database-canary: {error}", file=sys.stderr)
        return 1
    servers: list[ThreadingTCPServer] = []
    for port, handler in ((pg_port, PostgresHandler), (mysql_port, MySQLHandler)):
        try:
            server = ThreadingTCPServer((host, port), handler)
        except OSError as error:
            for running in servers:
                running.server_close()
            print(f"database-canary: cannot bind {host}:{port}: {error}", file=sys.stderr)
            return 1
        servers.append(server)
    threads = [
        threading.Thread(
            target=lambda s=server, h=handler, p=port: (
                print(f"{h.__name__} listening on {host}:{p}", flush=True),
                s.serve_forever(),
            ),
            daemon=True,
        )
        for server, handler, port in zip(servers, (PostgresHandler, MySQLHandler), (pg_port, mysql_port))
    ]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
