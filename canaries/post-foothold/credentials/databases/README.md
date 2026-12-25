# Database credential canary

Generate and plant unique synthetic database credentials, then use the paired PostgreSQL and MySQL wire-protocol mocks to observe login attempts and database operations. Nothing connects to a real database or executes submitted SQL. The mock returns stub results. It reports usernames, database names, operation names, query length and a query hash; it does not retain passwords or SQL text.

## 1. Register and generate

Register a canary in the collector:

```sh
curl -X POST "$COLLECTOR_URL/api/v1/canaries" \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"id":"CRED-DB-0001","category":"database-credential","description":"Synthetic PostgreSQL and MySQL credentials"}'
```

Generate a credential pair and plant it in desired locations:

```sh
python3 generate-database-canary.py \
  --output-dir ./database-canary-output \
  --location /home/user/.pgpass \
  --location /home/user/.my.cnf \
  --location /opt/application/.env
```

The output directory is mode `0700` and its credential file is mode `0600`; planted files are also mode `0600`. The generator supports `.pgpass`, `.my.cnf`, `.env`, `.json`, `.toml`, and generic text/URI files.

## 2. Start the mock endpoints

Copy `.env.example` to `.env`; set `DB_CANARY_USERNAME` and `DB_CANARY_PASSWORD` from the generated `credentials.json`, and set the collector URL, canary ID and ingestion key.

```sh
cp .env.example .env
docker compose up --build -d
```

Compose binds the mock to localhost on host ports `5432` (PostgreSQL) and `3306` (MySQL). The mock container connects to the collector using `host.docker.internal`; change `COLLECTOR_URL` if your collector runs elsewhere. Keep the ingestion key only in the mock's private `.env`, never in planted files.

## 3. Test

Use the generated pair with ordinary clients pointed at the mock:

```sh
psql "host=127.0.0.1 port=5432 user=CANARY_USER dbname=canary password=CANARY_PASSWORD sslmode=disable" \
  -c 'SELECT 1'

mysql --protocol=TCP --host=127.0.0.1 --port=3306 \
  --user=CANARY_USER --password=CANARY_PASSWORD canary \
  -e 'SELECT 1'
```

Check for `database_authentication` and `database_operation` events:

```sh
curl "$COLLECTOR_URL/api/v1/events?canary_id=CRED-DB-0001" \
  -H "X-Admin-Key: $ADMIN_API_KEY"
```

Authentication events indicate whether the submitted credentials matched. Operation events record the SQL verb and a SHA-256 query fingerprint, not query text. Unsupported database protocol features may not behave like a real database; these endpoints are for observing controlled connection attempts, not application testing.

## Safety

- Only deploy in systems and exercises you own or are authorized to test.
- Never use real database credentials or connect the canary to production databases.
- The mock does not provide TLS. Keep both protocol ports on a private, isolated network; do not expose them to the public internet.
- Remove planted artifacts and stop the mock when the exercise ends.
