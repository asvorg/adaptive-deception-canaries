# Adaptive Deception Canaries

**A modular deception platform for detecting, observing, and studying interactions by attackers, automated security tools, and autonomous AI agents.**

Adaptive Deception Canaries provides deployable deception artifacts and a centralized event collector. The project aims to make interactions with planted credentials, files, services, and other synthetic resources observable and measurable.

Rather than relying exclusively on traditional honeypots, the project focuses on placing convincing but harmless artifacts in environments where attackers and autonomous agents might discover them.

The goal is not only to detect interactions, but also to understand how automated agents investigate environments, discover credentials, follow infrastructure references, and attempt to use resources.

> **Project status:** Early development. Several credential canaries and the central collector have working implementations. Other directories are currently organizational scaffolding or planned development areas.

---

## Core Concepts

### 1. Deception Artifacts

Canaries are deliberately planted resources that should have no legitimate operational purpose.

Examples include:

- Synthetic SSH private keys.
- Fake AWS credentials.
- Synthetic database credentials.
- Deceptive configuration files.
- Fake infrastructure references.
- Decoy API endpoints and MCP tools.

Interactions with these resources generate events that can be forwarded to the central collector.

### 2. Centralized Event Collection

The project includes a self-hosted collector built with **FastAPI and SQLite**.

It provides:

- Canary registration.
- Authenticated event ingestion.
- Unique HTTP callback URLs.
- Event storage and retrieval.
- Event filtering and statistics.
- Docker Compose deployment.

Canary integrations communicate with the collector using structured events.

### 3. AI Agent Behavior Research

An important direction of this project is understanding how autonomous agents interact with deceptive environments.

Potential research areas include:

- Credential discovery and usage.
- Automated reconnaissance.
- Infrastructure enumeration.
- Tool selection and invocation.
- Resource traversal.
- Deception-chain interaction patterns.
- Agent investigation duration and engagement.

The intention is to make it possible to study not just whether a canary was triggered, but also the sequence of interactions surrounding it.

---

### Canary Categories

| Category | Purpose |
|---|---|
| `ai-agents/` | Deception artifacts targeting AI agent configurations, MCP tools, and tool descriptions. |
| `exfiltration/` | Detect interactions with deceptive DNS and HTTP destinations. |
| `infrastructure/` | Deceptive cloud, database, Docker, and Kubernetes resources. |
| `post-foothold/` | Artifacts designed to detect activity after an attacker has gained access to an environment. |
| `pre-foothold/` | Deceptive resources designed to detect reconnaissance and discovery attempts before initial access. |

The categories describe different aspects of deception. A single canary may be relevant to multiple attack stages or behaviors.

---

## Implemented Canaries

### SSH Credential Canary

**Location:** `canaries/post-foothold/credentials/ssh/`

Detects successful public-key authentication using a deliberately planted SSH private key.

Features:

- Dedicated restricted OpenSSH account.
- Disposable SSH key pair.
- Forced command execution.
- No interactive shell or forwarding.
- Authentication event reporting.
- Client IP collection.

A successful authentication generates an `ssh_key_authentication` event.

Reading or copying the private key alone does not trigger an authentication event.

[SSH Canary Documentation](canaries/post-foothold/credentials/ssh/README.md)

### AWS Credential Canary

**Location:** `canaries/post-foothold/credentials/aws/`

Generates synthetic AWS-style credentials and detects attempts to use them against a controlled mock API.

Features:

- Unique synthetic access key and secret generation.
- Configurable credential planting locations.
- AWS Signature Version 4 validation.
- Controlled mock API.
- API operation monitoring.
- Collector integration.

The mock does not communicate with AWS or access real cloud resources.

Valid synthetic signatures generate `aws_api_operation` events, while unknown credentials or invalid signatures generate `aws_api_attempt` events.

[AWS Canary Documentation](canaries/post-foothold/credentials/aws/README.md)

### Database Credential Canary

**Location:** `canaries/post-foothold/credentials/databases/`

Generates synthetic database credentials and deploys controlled PostgreSQL and MySQL protocol mocks.

Features:

- Synthetic credential generation.
- PostgreSQL mock endpoint.
- MySQL mock endpoint.
- Authentication attempt monitoring.
- Database operation monitoring.
- Query fingerprinting.

The mocks return synthetic results and do not connect to real databases or execute submitted SQL.

[Database Canary Documentation](canaries/post-foothold/credentials/databases/README.md)

### Agent Attack-Surface Chain

**Location:** `canaries/pre-foothold/agent-attack-surface/`

Links a fake admin portal to API documentation, a cloneable synthetic Git repository, a configuration that references a final canary hostname, and a simulated endpoint. Each HTTP interaction has a unique event ID and is reported to the collector.

[Agent Attack-Surface Documentation](canaries/pre-foothold/agent-attack-surface/README.md)

### Linux Filesystem Canary

**Location:** `canaries/post-foothold/filesystem/linux/`

A Linux filesystem monitoring component designed to detect access to planted deceptive files.

Features include:

- Filesystem event monitoring using Linux `inotify`.
- Systemd service integration.
- Configurable collector integration.
- Structured event reporting.

The current implementation monitors a designated bait file and reports filesystem access events.

[Linux Filesystem Canary Documentation](canaries/post-foothold/filesystem/linux/README.md)

---

## Collector

The AI Agent Canary Collector is the central component responsible for receiving and storing canary interactions.

**Technology:**
- Python 3.11+
- FastAPI
- SQLite
- Docker Compose

### Features

| Feature | Description |
|---|---|
| Canary registration | Register and identify deployed canaries. |
| Event ingestion | Receive authenticated events from integrations. |
| HTTP callbacks | Generate unique callback URLs for individual canaries. |
| Event storage | Persist events in SQLite. |
| Event queries | Retrieve and filter recorded interactions. |
| Statistics | Retrieve aggregate event counts. |

### Event Example

A canary interaction is represented as a structured event:

```json
{
  "canary_id": "CRED-AWS-0001",
  "event_type": "aws_api_operation",
  "metadata": {
    "operation": "GetCallerIdentity",
    "signature_valid": true,
    "credential_match": true
  }
}
```

The event schema allows different canary implementations to report interactions through a common interface.

### Running the Collector

Clone the repository:

```bash
git clone https://github.com/asvorg/adaptive-deception-canaries.git
cd adaptive-deception-canaries/collector/ai-agent-canary-collector
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure environment variables:

```bash
cp .env.example .env
```

Configure separate random values for the administrative and ingestion API keys.

Start the collector:

```bash
set -a
source .env
set +a

uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

Alternatively, use Docker Compose:

```bash
docker compose up --build -d
```

For additional configuration and API documentation, see [collector/README.md](collector/README.md).

---

## Future Development

The project is intended to grow beyond individual canary artifacts into an interconnected deception environment.

### Deception Chains

Multiple canaries could be connected to create synthetic environments that encourage further investigation.

For example:

```text
       Fake AWS Credentials
                |
                v
        Synthetic AWS Account
                |
                v
          Fake S3 Buckets
                |
                v
       Synthetic Backup Files
                |
                v
       Fake Deployment Config
                |
                v
       Deceptive HTTP Endpoint
```

Each resource would have its own identifier, allowing the collector to reconstruct interaction sequences.

### Agent Engagement Measurement

By correlating interactions, the collector could measure:

- Number of interactions.
- Investigation duration.
- Number of resources explored.
- Different interfaces and tools used.
- Credential discovery versus credential usage.
- Progress through deception chains.

This could provide useful data for researching the behavior of autonomous security agents.

### Additional Canary Types

Potential additions include:

- Windows filesystem canaries.
- Additional cloud credential providers.
- Git repository canaries.
- Web reconnaissance canaries.
- DNS exfiltration canaries.
- HTTP upload canaries.
- Deceptive MCP servers.
- Synthetic internal infrastructure.
- Application configuration canaries.

These are development directions, not claims of currently implemented functionality.

---

## Design Principles

**1. Harmless by design**

Canaries must not provide access to real infrastructure, credentials, or sensitive information.

**2. Unique identification**

Each deployed canary should have a unique identifier to support event correlation and attribution to a specific artifact.

**3. Centralized telemetry**

Different canary implementations should report events through a common collector interface.

**4. Modular architecture**

Canaries should be independently deployable and should not require modifications to unrelated components.

**5. Observable behavior**

Events should distinguish between discovery, attempted usage, and confirmed successful interactions.

**6. Responsible deployment**

Canaries should only be deployed in environments owned by the operator or where explicit authorization has been granted.

---

## Security and Privacy

- Never use real credentials in canary artifacts.
- Never reuse planted SSH keys or synthetic cloud credentials for actual services.
- Keep collector ingestion keys separate from planted artifacts.
- Avoid exposing mock services or the collector directly to untrusted networks without appropriate protections.
- Use isolated environments for testing.
- Minimize collection of sensitive information.
- Treat events as observations, not proof of malicious intent or AI identity.
- Review applicable privacy requirements before collecting identifying metadata.

---

## Contributing

Contributions, suggestions, and research ideas are welcome.

Potential contribution areas include:

- New deception artifacts.
- Additional protocol mocks.
- AI agent behavior research.
- Collector improvements.
- Event correlation.
- Deployment automation.
- Documentation and testing.

The project is under active development, and its architecture and capabilities will evolve as new canary types are introduced.
