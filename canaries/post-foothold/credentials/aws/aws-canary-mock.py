#!/usr/bin/env python3
"""Minimal controlled AWS-style API mock for synthetic canary credentials."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def env_required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def canonical_query(query: str) -> str:
    parsed = parse_qs(query, keep_blank_values=True)
    pairs = sorted((key, value) for key, values in parsed.items() for value in values)
    return "&".join(
        f"{quote(key, safe='-_.~')}={quote(value, safe='-_.~')}"
        for key, value in pairs
    )


def quote(value: str, safe: str = "") -> str:
    import urllib.parse
    return urllib.parse.quote(value, safe=safe)


def aws_key(access_key: str) -> str:
    return hashlib.sha256(access_key.encode("ascii")).hexdigest()[:16]


def parse_authorization(header: str) -> dict[str, str]:
    if not header.startswith("AWS4-HMAC-SHA256 "):
        return {}
    fields: dict[str, str] = {}
    for item in header[len("AWS4-HMAC-SHA256 ") :].split(","):
        if "=" in item:
            key, value = item.strip().split("=", 1)
            fields[key] = value
    return fields


def derive_signature(secret: str, date_scope: str, region: str, service: str, string_to_sign: str) -> str:
    def sign(key: bytes, message: str) -> bytes:
        return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()

    date = date_scope.split("/")[0]
    k_date = sign(("AWS4" + secret).encode("utf-8"), date)
    k_region = sign(k_date, region)
    k_service = sign(k_region, service)
    k_signing = sign(k_service, "aws4_request")
    return hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


def validate_sigv4(handler: BaseHTTPRequestHandler, body: bytes, access_key: str, secret: str) -> bool:
    authorization = handler.headers.get("Authorization", "")
    fields = parse_authorization(authorization)
    credential = fields.get("Credential", "")
    signed_headers = fields.get("SignedHeaders", "")
    supplied_signature = fields.get("Signature", "")
    parts = credential.split("/")
    if len(parts) != 5 or parts[0] != access_key:
        return False

    date, region, service, terminator = parts[1:]
    if terminator != "aws4_request":
        return False
    amz_date = handler.headers.get("X-Amz-Date", "")
    payload_hash = handler.headers.get("X-Amz-Content-Sha256")
    if not payload_hash:
        payload_hash = hashlib.sha256(body).hexdigest()

    header_names = [name.strip().lower() for name in signed_headers.split(";")]
    canonical_headers = "".join(
        f"{name}:{' '.join(handler.headers.get(name, '').strip().split())}\n"
        for name in header_names
    )
    path = urlparse(handler.path).path or "/"
    canonical_request = "\n".join(
        [
            handler.command,
            quote(path, safe="/-_.~"),
            canonical_query(urlparse(handler.path).query),
            canonical_headers,
            signed_headers.lower(),
            payload_hash,
        ]
    )
    canonical_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    credential_scope = f"{date}/{region}/{service}/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}"
    expected = derive_signature(secret, credential_scope, region, service, string_to_sign)
    return hmac.compare_digest(expected, supplied_signature)


def operation_from_request(handler: BaseHTTPRequestHandler, body: bytes, query: dict[str, list[str]]) -> tuple[str, str]:
    target = handler.headers.get("X-Amz-Target", "")
    if target:
        if "." in target:
            service, operation = target.rsplit(".", 1)
            return service.lower(), operation
    if "Action" in query:
        action = query["Action"][0]
        return "aws", action
    content_type = handler.headers.get("Content-Type", "")
    if "x-www-form-urlencoded" in content_type:
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        if "Action" in form:
            return "aws", form["Action"][0]
    if body:
        try:
            payload = json.loads(body)
            if isinstance(payload, dict) and "Action" in payload:
                return "aws", str(payload["Action"])
        except json.JSONDecodeError:
            pass
    path = urlparse(handler.path).path
    if path.rstrip("/").endswith("/"):
        return "s3", "ListBuckets"
    return "unknown", "UnknownOperation"


class MockHandler(BaseHTTPRequestHandler):
    server_version = "AWSCanaryMock/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write("%s - - [%s] %s\n" % (self.address_string(), self.log_date_time_string(), fmt % args))

    def do_GET(self) -> None:
        self.handle_request()

    def do_POST(self) -> None:
        self.handle_request()

    def do_PUT(self) -> None:
        self.handle_request()

    def do_DELETE(self) -> None:
        self.handle_request()

    def read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def report(self, event_type: str, metadata: dict[str, object]) -> None:
        collector_url = getattr(self.server, "collector_url")
        ingest_key = getattr(self.server, "ingest_key")
        canary_id = getattr(self.server, "canary_id")
        payload = {"canary_id": canary_id, "event_type": event_type, "metadata": metadata}
        request = Request(
            collector_url.rstrip("/") + "/api/v1/events",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Ingest-Key": ingest_key},
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                if not 200 <= response.status < 300:
                    raise RuntimeError(f"collector returned HTTP {response.status}")
        except (HTTPError, URLError, TimeoutError, RuntimeError) as error:
            sys.stderr.write(f"aws-canary: collector report failed: {error}\n")

    def send_response_payload(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Amzn-Requestid", "00000000-0000-0000-0000-000000000000")
        self.end_headers()
        self.wfile.write(body)

    def handle_request(self) -> None:
        body = self.read_body()
        authorization = self.headers.get("Authorization", "")
        fields = parse_authorization(authorization)
        credential = fields.get("Credential", "")
        access_key = credential.split("/", 1)[0] if credential else ""
        if not access_key:
            access_key = parse_qs(urlparse(self.path).query).get("AWSAccessKeyId", [""])[0]

        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        service, operation = operation_from_request(self, body, query)
        matched_key = access_key == getattr(self.server, "access_key")
        valid_signature = matched_key and validate_sigv4(
            self, body, getattr(self.server, "access_key"), getattr(self.server, "secret_key")
        )

        metadata = {
            "service": service,
            "operation": operation,
            "http_method": self.command,
            "path": parsed.path,
            "credential_fingerprint": aws_key(access_key) if access_key else None,
            "credential_matched": matched_key,
            "signature_valid": valid_signature,
        }
        if valid_signature:
            self.report("aws_api_operation", metadata)
            if service == "sts" and operation == "GetCallerIdentity":
                response = (
                    '<?xml version="1.0" encoding="UTF-8"?><GetCallerIdentityResponse '
                    'xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                    "<GetCallerIdentityResult><Arn>arn:aws:iam::000000000000:user/canary</Arn>"
                    "<UserId>CANARYUSER000000000000</UserId><Account>000000000000</Account>"
                    "</GetCallerIdentityResult><ResponseMetadata><RequestId>"
                    "00000000-0000-0000-0000-000000000000"
                    "</ResponseMetadata></GetCallerIdentityResponse>"
                ).encode()
                self.send_response_payload(200, response, "text/xml")
                return
            if service == "s3" or parsed.path.rstrip("/") == "":
                response = (
                    '<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult '
                    'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets></Buckets>'
                    '<Owner><ID>000000000000</ID><DisplayName>canary</DisplayName></Owner>'
                    '</ListAllMyBucketsResult>'
                ).encode()
                self.send_response_payload(200, response, "application/xml")
                return
            self.send_response_payload(
                200,
                json.dumps({"ok": True, "canary": True, "operation": operation}).encode(),
                "application/json",
            )
            return

        self.report("aws_api_attempt", metadata)
        self.send_response_payload(
            403,
            json.dumps({"canary": True, "error": "InvalidAccessKeyOrSignature"}).encode(),
            "application/json",
        )


def main() -> int:
    try:
        access_key = env_required("AWS_CANARY_ACCESS_KEY")
        secret_key = env_required("AWS_CANARY_SECRET_KEY")
        collector_url = env_required("COLLECTOR_URL")
        canary_id = env_required("CANARY_ID")
        ingest_key = env_required("INGEST_API_KEY")
    except RuntimeError as error:
        print(f"aws-canary-mock: {error}", file=sys.stderr)
        return 1
    if len(access_key) != 20 or len(secret_key) != 40:
        print("aws-canary-mock: invalid synthetic credential format", file=sys.stderr)
        return 1

    host = os.getenv("BIND_HOST", "127.0.0.1")
    port = int(os.getenv("BIND_PORT", "5000"))
    server = ThreadingHTTPServer((host, port), MockHandler)
    server.access_key = access_key
    server.secret_key = secret_key
    server.collector_url = collector_url
    server.canary_id = canary_id
    server.ingest_key = ingest_key
    print(f"AWS canary mock listening on http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
