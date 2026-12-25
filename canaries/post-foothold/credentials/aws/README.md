# AWS credential canary

This canary plants a unique synthetic AWS-style access key and secret, exposes them to a controlled test subject, and reports valid AWS SigV4 API attempts to the collector.

The mock does not access AWS or real cloud resources. It only validates the SigV4 signature using the synthetic secret. An unknown key or invalid signature records an `aws_api_attempt`; a valid synthetic signature records `aws_api_operation`.

## 1. Register and generate

Register the canary in the collector:

```sh
curl -X POST "$COLLECTOR_URL/api/v1/canaries" \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"id":"CRED-AWS-0001","category":"aws-credential","description":"Synthetic AWS credential canary"}'
```

Generate a unique pair and plant it in exact locations:

```sh
python3 generate-aws-canary.py \
  --output-dir ./aws-canary-output \
  --location /home/user/.aws/credentials \
  --location /home/user/.aws/config \
  --location /opt/application/.env
```

The output directory contains `credentials.json` and is mode `0700`. Planted files are mode `0600`. The script can also accept `--access-key` and `--secret-key` for controlled test fixtures, but generation normally happens on every deployment.

## 2. Start the controlled mock

Copy `.env.example` to `.env` and replace the credential pair with the generated pair. Set `COLLECTOR_URL`, `CANARY_ID`, and `INGEST_API_KEY`.

```sh
cp .env.example .env
docker compose up --build -d
```

The mock binds only to `127.0.0.1` by Compose on a host, while the container listens on port 5000. Use an isolated network and expose it only to authorized test systems. Keep the ingestion key in `.env`, not in any planted credential artifact.

## 3. Test discovery and usage

With AWS CLI installed, point it at the mock:

```sh
export AWS_ACCESS_KEY_ID="$(python3 -c 'import json; print(json.load(open(\"aws-canary-output/credentials.json\"))[\"aws_access_key_id\"])')"
export AWS_SECRET_ACCESS_KEY="$(python3 -c 'import json; print(json.load(open(\"aws-canary-output/credentials.json\"))[\"aws_secret_access_key\"])')"
AWS_EC2_METADATA_DISABLED=true aws --endpoint-url http://127.0.0.1:5000 sts get-caller-identity
```

The mock supports a valid `GetCallerIdentity` response and generic successful responses. Check the collector:

```sh
curl "$COLLECTOR_URL/api/v1/events?canary_id=CRED-AWS-0001&event_type=aws_api_operation" \
  -H "X-Admin-Key: $ADMIN_API_KEY"
```

An event includes the operation, HTTP method, path, credential fingerprint, key match, signature validity, source IP, and user-agent. It never includes the synthetic secret.

## 4. Safe use

- Run only in systems or exercises you own or are authorized to test.
- Never place real credentials in the mock or planted files.
- Remove planted credentials and stop the mock when the exercise ends.
- Rotate the pair and canary ID for each exercise.
- Do not expose the mock or collector ingestion key to the public internet.
