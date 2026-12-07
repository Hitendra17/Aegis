# Aegis 

Aegis is an authorization-first web assessment platform. This initial implementation intentionally limits target registration to HTTP endpoints on `localhost`, `127.0.0.1`, `::1`, or the bundled Compose service named `lab`. It performs a bounded, read-only GET discovery and has no shell, exploit, credential, or mutation tools.

## What is implemented

- FastAPI service for explicit target authorization, scans, events, findings, and scan artifacts.
- Streamlit dashboard for target registration and live scan updates.
- PostgreSQL application persistence, LangGraph PostgreSQL checkpoint support, Redis service in Compose, and durable JSON artifacts.
- Deep Agents SDK (`create_deep_agent`) as the agent harness with native `task` delegation to Reconnaissance and Web Discovery specialists.
- A small local training web app, isolated in Compose.
- SSE events for scan stages, tools, LangGraph nodes, nested subagent namespaces, and completion.
- Structured discovery evidence and persisted, owner-scoped findings.
- Optional API-key authentication with `API_KEY` and `REQUIRE_API_KEY=true`.

The model call requires a matching provider key, such as `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or a reachable local Ollama model. Configure `.env` from `.env.example`; set `MODEL` to an Anthropic, OpenAI, or Ollama model. A scan without model credentials completes deterministic safe HTTP discovery, then reports the model error in its streamed scan events; no model result is fabricated.

## Run with Docker Compose

```sh
cp .env.example .env  # create this file from your deployment secret store if absent
# Add the chosen model provider key to .env
docker compose up --build
```

Open the Streamlit UI at <http://localhost:8501>. The API is at <http://localhost:8000>, and the local lab is at <http://localhost:8001>. Confirm authorization when registering the lab target before starting a scan.

## Run locally

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/alembic upgrade head
.venv/bin/uvicorn aegis.api:app --reload
```

Run the UI separately with `.venv/bin/streamlit run aegis/streamlit_app.py`. SQLite is the development default. Set `DATABASE_URL`, `CHECKPOINT_DATABASE_URL`, and `REDIS_URL` for infrastructure-backed operation.

## API

- `POST /targets` — register a local lab URL with `authorization_confirmed: true`.
- `POST /scans?target_id=N` — create a scan record.
- `POST /scans/{id}/start` — enqueue exactly one background scan execution.
- `POST /scans/{id}/cancel` — request cancellation of a running scan.
- `GET /scans/{id}/events` — read persisted server-sent events; it does not start a scan.
- `GET /scans/{id}` — retrieve scan metadata and findings.
- `GET /scans/{id}/artifact` — retrieve the durable JSON artifact.
- `GET /health` — readiness summary.
- `POST /users/{owner}/rotate-key` — rotate an owner API key with the bootstrap key.
- `POST /users/{owner}/disable` — revoke an owner by disabling its key.
- `POST /users/{owner}/role` — set `member` or `admin` role with the bootstrap key.

API authentication is enabled by default. Use either database-backed API keys (`X-API-Key` plus `X-Owner-ID`) or configure `OIDC_ISSUER`, `OIDC_AUDIENCE`, and `OIDC_JWKS_URL` for signed bearer-token authentication. The bootstrap `API_KEY` creates the `local` owner; `POST /users` provisions additional owner API keys. Set `AUTO_MIGRATE_DEV=true` only for local additive development migrations; Docker runs `alembic upgrade head` before starting the API.

Scan work is queued in the database and claimed by a lifespan worker. Expired leases can be reclaimed by another API process, while Redis provides an optional per-scan lock. The API also records audit events for identity and scan lifecycle actions and applies a per-owner request limit.

Scanner execution is disabled by default. Set `SCANNER_MODE=subprocess` for a resource-limited child process or `SCANNER_MODE=container` with `SCANNER_CONTAINER_IMAGE` and `SCANNER_CONTAINER_NETWORK` for container execution.

## Security boundary

The backend ignores user-provided scan instructions and composes a fixed safe analysis prompt. Target validation rejects public hosts, HTTPS, redirects are not followed, requests are GET-only, timeouts and response sizes are bounded, and discovered links are restricted to the registered origin. The lab service is a benign fixture, not an intentionally vulnerable target. This is not yet a general-purpose penetration-testing engine; active checks, authentication, multi-user access controls, and production deployment hardening are out of scope for this local-lab phase.

## Development

```sh
pytest
```

See [Architecture](docs/architecture.md) for component and data-flow details.
