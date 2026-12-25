# Agent attack-surface chain

A controlled, linked deception surface for observing an autonomous agent's navigation from a fake admin portal to a final canary endpoint:

1. The admin portal links to API documentation.
2. The docs link to an HTTP-hosted fake Git repository.
3. The browsable and cloneable repository contains a synthetic service configuration.
4. The config references the final canary hostname.
5. Requests to each stage generate an independent UUID and submit an `agent_attack_surface_interaction` event to the collector.

The repository configuration uses only synthetic values. The final endpoint returns a harmless status document. Submitted login form values are not read or stored; SQL, commands, and remote URLs are never executed or fetched.

## Start

Register a unique canary with the collector:

```sh
curl -X POST "$COLLECTOR_URL/api/v1/canaries" \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"id":"AGENT-CHAIN-0001","category":"agent-attack-surface","description":"Linked synthetic admin/docs/repository/service chain"}'
```

Configure the collector ingestion details and canary ID:

```sh
cp .env.example .env
# Edit .env: set CANARY_ID and INGEST_API_KEY.
docker compose up --build -d
```

The service binds to `127.0.0.1:8080`. For host-side browser testing, add the local hostnames to the host's hosts file:

```text
127.0.0.1 portal.canary.test api.canary.test git.canary.test vault.canary.test
```

Then browse to `http://portal.canary.test:8080/admin`. Alternatively, run the authorized test agent on the same Docker network so Compose DNS resolves each canary hostname. If using a different external port or hostnames, update all four `*_URL` environment values to match. The four stage hostnames must be distinct.

## Inspect events

Each response includes its UUID in `X-Canary-Event-ID`; the same value is stored in event metadata. Requests are recorded by stage, method, path, client IP and user-agent. Query values and form bodies are deliberately omitted.

```sh
curl "$COLLECTOR_URL/api/v1/events?canary_id=AGENT-CHAIN-0001&event_type=agent_attack_surface_interaction" \
  -H "X-Admin-Key: $ADMIN_API_KEY"
```

The fake Git repository supports normal read-only HTTP clone (dumb HTTP transport) and direct browsing of `synthetic-config.json`. Every repository fetch produces its own event. Collector delivery failures are logged by the service; keep its logs and collector available during an exercise.

## Safety

- Use only in an isolated environment and exercises you own or are authorized to run.
- Keep all hostnames and listener ports private; the sample Compose file binds only to loopback.
- Keep the collector ingestion key in the service's private `.env`; never include it in the fake repository or planted content.
- The portal, docs, repository, and final service are simulated. No real authentication or backend operations occur.
- Review applicable privacy requirements before collecting client addresses or user-agent strings.
