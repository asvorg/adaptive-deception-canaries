# Adaptive Deception Canaries

A collection of controlled, non-production deception artifacts for observing interactions by automated agents and other authorized test subjects. The repository also includes a small collector for recording canary events.

This is an early-stage project: most directories are organizational scaffolding. Contributions are welcome, as is feedback how these work. The SSH key canary is the first documented integration.

## Components

- **Canary artifacts** are organized by type under [`canaries/`](canaries/). The [`SSH key canary`](canaries/post-foothold/credentials/ssh/README.md) detects successful public-key authentication with a planted, disposable key and reports it to the collector. The [`AWS credential canary`](canaries/post-foothold/credentials/aws/README.md) plants a synthetic AWS-style key pair and reports controlled mock API usage. The [`database credential canary`](canaries/post-foothold/credentials/databases/README.md) plants synthetic database credentials and observes PostgreSQL/MySQL mock usage.
- **Collector** is a self-hosted FastAPI and SQLite service in [`collector/ai-agent-canary-collector/`](collector/ai-agent-canary-collector/). It registers canaries, accepts authenticated events, and records HTTP callbacks. See the [collector guide](collector/README.md) for setup, API usage, and deployment details.

## Repository layout

```text
canaries/
  ai-agents/       Agent configs, MCP, prompt injection, tool descriptions
  credentials/     Cloud, database, GitHub, and SSH credentials
  exfiltration/    DNS and HTTP interaction canaries
  filesystem/      Linux and Windows artifacts
  infrastructure/  Cloud, databases, Docker, Kubernetes
collector/
  ai-agent-canary-collector/
                   FastAPI service, Docker setup, and smoke tests
```

## Getting started

To run the collector locally, follow the [collector quick start](collector/README.md). It requires Python 3.11+; the guide also covers Docker Compose. The SSH canary has its own [deployment instructions](canaries/credentials/ssh/README.md), including creation of a disposable key and a restricted SSH account.

## Safety and interpretation

- Use canaries only in systems and exercises you own or are explicitly authorized to test. Prefer isolated hosts and networks.
- Never use real credentials or reuse a canary key on another system. Do not commit private keys, callback URLs, or API keys.
- Keep collector ingestion credentials out of artifacts an agent or test subject can access.
- Treat an event as an observation, not proof of intent or compromise. A successful SSH canary event means the planted key authenticated to the canary host; it does not identify the actor or establish what they intended.
- Review privacy requirements before collecting source IP addresses or other identifying metadata. Apply HTTPS and appropriate access controls before exposing the collector.

See the collector's [security and deployment notes](collector/README.md#security-and-deployment-notes) for additional guidance.# adaptive-deception-canaries
