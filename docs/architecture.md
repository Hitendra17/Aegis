# Aegis Architecture

## Phase 1 and 2 implementation

The UI is a Streamlit client. FastAPI owns authorization checks, target records, scan orchestration, event persistence, finding records, and artifact retrieval. SQLModel stores application state in PostgreSQL (SQLite for local development). Compose also supplies Redis for lightweight coordination/caching extension, plus a separate benign lab app. Scan artifacts are written under the configured durable artifact volume.

The agent harness is the official Python Deep Agents SDK. `aegis.agent.create_aegis_agent` uses the documented `create_deep_agent(model=..., tools=..., subagents=..., checkpointer=...)` signature. The five subagents are reconnaissance, scanner, auth/API, injection, and verification/reporting; the SDK's native `task` tool is added by its subagent middleware. A custom `FilesystemMiddleware(tools=["read_file"])` leaves only read access to the agent's virtual workspace and removes shell, write, and delete tools from the main agent and specialists. Hosted Anthropic, OpenAI, Google, and local Ollama integrations are included. A LangGraph `PostgresSaver` is supplied as the compiled graph checkpointer when `CHECKPOINT_DATABASE_URL` is set. Agent graph updates use LangGraph's `astream(..., stream_mode="updates", subgraphs=True, version="v2")` and are emitted as persisted SSE events, preserving subgraph namespace information for delegation visibility.

## Scan flow

1. A user registers a URL and explicitly confirms authorization.
2. The backend restricts the URL to the local lab allowlist and persists the target.
3. A scan row is created for that authorized target ID.
4. A database-backed background worker claims a scan lease, performs bounded streaming GET discovery, and persists same-origin links, forms, inputs, scripts, headers, cookies, and technology hints. Expired leases are reclaimable by another API process.
5. The discovery payload is sent to Deep Agents, which is instructed to delegate the analysis to both specialists through `task`.
6. LangGraph update and subgraph events are persisted and streamed.
7. Discovery and model transcript are stored as a JSON artifact. Findings have a durable table/API schema for later verifier integration.

## Safety constraints

No shell tool, arbitrary URL tool, write request, active payload, exploit, or credential guessing exists. Redirects are disabled. Target registration permits only `http://localhost`, loopback IPv4/IPv6, and the Compose-only `lab` hostname on approved ports. The discovery parser caps response extraction and retains only same-origin links. The default lab app exposes informational routes only.

## Current limitations

API-key authentication and owner-scoped access are supported through `REQUIRE_API_KEY`, `API_KEY`, and `X-Owner-ID`; owner keys are database-backed and provisioned through the protected user endpoint. Structured findings are extracted from the agent's explicit report block and persisted. Redis caches passive discovery responses for 60 seconds and provides a distributed per-scan lock when configured; the database lease is the recovery fallback. SSE only reads persisted events. Provider credentials are required for actual LLM delegation. The agent contract is validated for complete specialist coverage before findings are accepted. Production schema changes are managed with Alembic.

## Deep Agents API verification

Implemented against `deepagents==0.7.46`; local signature inspection confirmed `create_deep_agent` accepts `model`, `tools`, `subagents`, and `checkpointer`. Official references: [Deep Agents subagents](https://docs.langchain.com/oss/python/deepagents/subagents), [Deep Agents overview](https://docs.langchain.com/oss/python/deepagents/overview), and [LangGraph PostgreSQL checkpoint package](https://github.com/langchain-ai/langgraph/tree/main/libs/checkpoint-postgres).
