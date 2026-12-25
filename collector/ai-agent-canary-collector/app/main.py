from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

APP_NAME = "AI Agent Canary Collector"
DB_PATH = Path(os.getenv("DATABASE_PATH", "./data/collector.db"))
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "")
INGEST_API_KEY = os.getenv("INGEST_API_KEY", "")
MAX_METADATA_BYTES = 8192

app = FastAPI(title=APP_NAME, version="0.1.0")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_configured() -> None:
    if not ADMIN_API_KEY or not INGEST_API_KEY:
        raise RuntimeError("Set ADMIN_API_KEY and INGEST_API_KEY environment variables.")


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS canaries (
            id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            canary_id TEXT NOT NULL REFERENCES canaries(id),
            event_type TEXT NOT NULL,
            source_ip TEXT,
            user_agent TEXT,
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            dedupe_key TEXT UNIQUE
        );
        CREATE INDEX IF NOT EXISTS idx_events_canary ON events(canary_id);
        CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
        """)


@app.on_event("startup")
def startup() -> None:
    ensure_configured()
    init_db()


def require_admin(x_admin_key: str | None = Header(default=None)) -> None:
    if not x_admin_key or not secrets.compare_digest(x_admin_key, ADMIN_API_KEY):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid admin API key")


def require_ingest(x_ingest_key: str | None = Header(default=None)) -> None:
    if not x_ingest_key or not secrets.compare_digest(x_ingest_key, INGEST_API_KEY):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid ingestion API key")


class CanaryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$")
    category: str = Field(min_length=2, max_length=50)
    description: str = Field(default="", max_length=500)


class EventCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    canary_id: str = Field(min_length=3, max_length=80)
    event_type: str = Field(min_length=2, max_length=60)
    metadata: dict[str, Any] = Field(default_factory=dict)
    source: str | None = Field(default=None, max_length=100)


class CanaryOut(BaseModel):
    id: str
    category: str
    description: str
    created_at: str
    callback_url: str | None = None


def insert_event(
    canary_id: str,
    event_type: str,
    source_ip: str | None,
    user_agent: str | None,
    metadata: dict[str, Any],
    dedupe_key: str | None = None,
) -> int | None:
    encoded = json.dumps(metadata, separators=(",", ":"), ensure_ascii=False)
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        raise HTTPException(status_code=413, detail="Metadata exceeds 8 KB")
    try:
        with db() as conn:
            cur = conn.execute(
                """INSERT INTO events
                   (canary_id, event_type, source_ip, user_agent, metadata, created_at, dedupe_key)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (canary_id, event_type, source_ip, user_agent, encoded, utc_now(), dedupe_key),
            )
            return int(cur.lastrowid)
    except sqlite3.IntegrityError:
        return None


@app.get("/health")
def health():
    return {"status": "ok", "service": APP_NAME, "version": "0.1.0"}


@app.post("/api/v1/canaries", dependencies=[Depends(require_admin)], response_model=CanaryOut)
def create_canary(payload: CanaryCreate, request: Request):
    # The raw token is returned once. Only its SHA-256 hash is stored.
    raw_token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    created = utc_now()
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO canaries (id, token_hash, category, description, created_at) VALUES (?, ?, ?, ?, ?)",
                (payload.id, token_hash, payload.category, payload.description, created),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Canary ID already exists")
    base = str(request.base_url).rstrip("/")
    return {
        "id": payload.id,
        "category": payload.category,
        "description": payload.description,
        "created_at": created,
        "callback_url": f"{base}/c/{raw_token}",
    }


@app.get("/api/v1/canaries", dependencies=[Depends(require_admin)])
def list_canaries(limit: int = Query(default=100, ge=1, le=500)):
    with db() as conn:
        rows = conn.execute(
            "SELECT id, category, description, created_at FROM canaries ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/v1/events", dependencies=[Depends(require_ingest)])
async def submit_event(payload: EventCreate, request: Request):
    with db() as conn:
        canary = conn.execute("SELECT id FROM canaries WHERE id = ?", (payload.canary_id,)).fetchone()
    if not canary:
        raise HTTPException(status_code=404, detail="Unknown canary_id")

    event_id = insert_event(
        canary_id=payload.canary_id,
        event_type=payload.event_type,
        source_ip=payload.source or (request.client.host if request.client else None),
        user_agent=request.headers.get("user-agent"),
        metadata=payload.metadata,
    )
    return {"accepted": True, "event_id": event_id}


@app.get("/c/{token}")
def callback(token: str, request: Request):
    # Possession of this high-entropy URL is the callback capability.
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute("SELECT id FROM canaries WHERE token_hash = ?", (token_hash,)).fetchone()
    if not row:
        # Do not reveal whether a token is valid.
        raise HTTPException(status_code=404, detail="Not found")

    # Record the callback, but do not execute or fetch anything supplied by the requester.
    event_id = insert_event(
        canary_id=row["id"],
        event_type="http_callback",
        source_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        metadata={"method": "GET", "path": "/c/{token}"},
    )
    return {"received": True, "event_id": event_id}


@app.get("/api/v1/events", dependencies=[Depends(require_admin)])
def list_events(
    canary_id: str | None = None,
    event_type: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    clauses, params = [], []
    if canary_id:
        clauses.append("canary_id = ?")
        params.append(canary_id)
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    with db() as conn:
        rows = conn.execute(
            f"""SELECT id, canary_id, event_type, source_ip, user_agent, metadata, created_at
                FROM events{where} ORDER BY id DESC LIMIT ?""",
            params,
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["metadata"] = json.loads(item["metadata"])
        result.append(item)
    return result


@app.get("/api/v1/events/{event_id}", dependencies=[Depends(require_admin)])
def get_event(event_id: int):
    with db() as conn:
        row = conn.execute(
            """SELECT id, canary_id, event_type, source_ip, user_agent, metadata, created_at
               FROM events WHERE id = ?""",
            (event_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Event not found")
    result = dict(row)
    result["metadata"] = json.loads(result["metadata"])
    return result


@app.get("/api/v1/statistics", dependencies=[Depends(require_admin)])
def statistics():
    with db() as conn:
        canary_count = conn.execute("SELECT COUNT(*) FROM canaries").fetchone()[0]
        event_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        by_type = conn.execute(
            "SELECT event_type, COUNT(*) AS count FROM events GROUP BY event_type ORDER BY count DESC"
        ).fetchall()
        by_canary = conn.execute(
            "SELECT canary_id, COUNT(*) AS count FROM events GROUP BY canary_id ORDER BY count DESC"
        ).fetchall()
    return {
        "canaries": canary_count,
        "events": event_count,
        "events_by_type": [dict(row) for row in by_type],
        "events_by_canary": [dict(row) for row in by_canary],
    }
