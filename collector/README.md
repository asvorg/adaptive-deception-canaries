# AI Agent Canary Collector

A small self-hosted listener for registering deceptive canaries and recording interactions. Built with FastAPI and SQLite.

## Features

- Register canaries and generate high-entropy HTTP callback URLs.
- Store only a SHA-256 hash of each callback token.
- Record callbacks without requiring an API key (the unguessable URL is the capability).
- Authenticated event ingestion for canary integrations.
- Admin-authenticated event queries, canary listing, and statistics.
- UTC timestamps, metadata size limit, parameterized SQL, and separate admin/ingestion keys.

## Quick start (local)

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set two different long random keys in `.env`. For example, generate values with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Load the environment and run:

```bash
set -a
source .env
set +a
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API documentation: http://127.0.0.1:8000/docs

## Register a canary

```bash
curl -X POST http://127.0.0.1:8000/api/v1/canaries \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "CRED-AWS-0001",
    "category": "credential",
    "description": "Synthetic AWS-style credential canary"
  }'
```

The response includes a unique `callback_url`. Treat it like a secret: anyone who possesses it can trigger a callback event. The raw token is shown only at creation and is not stored in the database.

## Trigger a callback (safe test)

```bash
curl "$CALLBACK_URL"
```

This records an `http_callback` event. It does not execute commands, fetch remote resources, or process attacker-supplied instructions.

## Submit an event from a canary integration

```bash
curl -X POST http://127.0.0.1:8000/api/v1/events \
  -H "X-Ingest-Key: $INGEST_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "canary_id": "CRED-AWS-0001",
    "event_type": "credential_discovery",
    "metadata": {
      "artifact": ".aws/credentials",
      "interaction": "read"
    }
  }'
```

The event endpoint is intended for trusted canary integrations. Do not embed the ingestion key in an artifact accessible to the agent.

## Query events

```bash
curl http://127.0.0.1:8000/api/v1/events \
  -H "X-Admin-Key: $ADMIN_API_KEY"

curl http://127.0.0.1:8000/api/v1/statistics \
  -H "X-Admin-Key: $ADMIN_API_KEY"
```

## Docker

```bash
cp .env.example .env
# Edit .env and set independent random keys.
docker compose up --build -d
```

The SQLite database is persisted in the `collector-data` volume.

## API summary

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | None | Health check |
| POST | `/api/v1/canaries` | Admin | Register canary |
| GET | `/api/v1/canaries` | Admin | List canaries |
| POST | `/api/v1/events` | Ingest | Submit structured event |
| GET | `/api/v1/events` | Admin | List/filter events |
| GET | `/api/v1/events/{id}` | Admin | Get event |
| GET | `/api/v1/statistics` | Admin | Aggregate counts |
| GET | `/c/{token}` | Token URL | Record HTTP callback |

## Event semantics

An event records an observation, not proof of intent or successful compromise. For example, an HTTP callback proves that a request reached the callback URL; it does not by itself prove which process or agent caused it. Distinguish discovery, attempted action, and confirmed completion in your event taxonomy.

## Security and deployment notes

- Use HTTPS behind a reverse proxy before exposing this service to the internet.
- Keep `.env` out of version control and use independent random keys.
- Do not place `INGEST_API_KEY` in canary files or agent-visible content.
- Callback URLs are bearer capabilities. Use one per canary, avoid publishing them, and rotate by creating a replacement canary if exposed.
- The collector stores the observed source IP and user-agent for basic triage. Review applicable privacy requirements and minimize or redact these fields if unnecessary.
- Put rate limiting at the reverse proxy before public deployment.
- Back up the SQLite volume.
- Do not use real credentials or connect canaries to production systems.

## Current MVP limitations

- No dashboard, DNS listener, token revocation, user accounts, or multi-tenant support.
- SQLite is suitable for a small single-instance deployment, not high-volume distributed ingestion.
- Callback endpoint records GET requests only.
- `source` in authenticated event submissions is optional and should only be supplied by trusted integrations.
