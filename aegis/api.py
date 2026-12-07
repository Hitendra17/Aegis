import asyncio
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from aegis.agent import create_aegis_agent
from aegis.artifacts import persist_artifact
from aegis.authorization import validate_local_lab_url
from aegis.db import init_db, session_scope
from aegis.discovery import discover
from aegis.models import Finding, Scan, ScanEvent, Target
from aegis.config import settings

app = FastAPI(title="Aegis API", version="0.1.0")


@app.on_event("startup")
def startup() -> None:
    init_db()


def get_session():
    yield from session_scope()


class TargetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    base_url: str
    authorization_confirmed: bool


@app.get("/health")
def health():
    return {"status": "ok", "deepagents": True, "model_configured": bool(__import__("os").getenv("ANTHROPIC_API_KEY") or __import__("os").getenv("OPENAI_API_KEY") or __import__("os").getenv("GOOGLE_API_KEY"))}


@app.post("/targets", status_code=201)
def register_target(request: TargetRequest, session: Session = Depends(get_session)):
    if not request.authorization_confirmed:
        raise HTTPException(400, "Explicit authorization confirmation is required")
    try:
        url = validate_local_lab_url(request.base_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    target = Target(name=request.name, base_url=url, authorization_confirmed=True)
    session.add(target)
    session.commit()
    session.refresh(target)
    return target


@app.get("/targets")
def list_targets(session: Session = Depends(get_session)):
    return session.exec(select(Target).order_by(Target.id.desc())).all()


@app.post("/scans", status_code=201)
def create_scan(target_id: int, session: Session = Depends(get_session)):
    target = session.get(Target, target_id)
    if target is None or not target.authorization_confirmed:
        raise HTTPException(404, "Authorized registered target not found")
    scan = Scan(id=str(uuid.uuid4()), target_id=target_id)
    session.add(scan)
    session.commit()
    session.refresh(scan)
    return scan.model_dump()


@app.get("/scans")
def list_scans(session: Session = Depends(get_session)):
    return session.exec(select(Scan).order_by(Scan.created_at.desc())).all()


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return {"scan": scan, "findings": session.exec(select(Finding).where(Finding.scan_id == scan_id)).all()}


@app.get("/scans/{scan_id}/artifact")
def get_artifact(scan_id: str, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    if scan is None or not scan.artifact_path or not Path(scan.artifact_path).exists():
        raise HTTPException(404, "Artifact not available")
    return json.loads(Path(scan.artifact_path).read_text(encoding="utf-8"))


async def _save_event(scan_id: str, event_type: str, payload: dict[str, Any]) -> str:
    from aegis.db import engine
    data = json.dumps(payload, default=str)
    with Session(engine) as session:
        session.add(ScanEvent(scan_id=scan_id, event_type=event_type, payload=data))
        session.commit()
    return data


def _model_ready() -> bool:
    model = settings.model.lower()
    if model.startswith("anthropic:"):
        return bool(os.getenv("ANTHROPIC_API_KEY"))
    if model.startswith("openai:"):
        return bool(os.getenv("OPENAI_API_KEY"))
    if model.startswith(("google:", "google_genai:", "gemini:")):
        return bool(os.getenv("GOOGLE_API_KEY"))
    # Local providers (for example Ollama) perform their own connection check.
    return True


async def run_scan_events(scan_id: str):
    from aegis.db import engine
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            yield "event: error\ndata: {\"error\":\"Scan not found\"}\n\n"
            return
        target = session.get(Target, scan.target_id)
        if target is None or not target.authorization_confirmed:
            yield "event: error\ndata: {\"error\":\"Authorization missing\"}\n\n"
            return
        scan.status = "running"
        session.add(scan)
        session.commit()
        base_url, target_id = target.base_url, target.id

    async def emit(kind: str, payload: dict[str, Any]):
        serialized = await _save_event(scan_id, kind, payload)
        return f"event: {kind}\ndata: {serialized}\n\n"

    try:
        yield await emit("scan_started", {"scan_id": scan_id, "target_id": target_id})
        yield await emit("tool_started", {"name": "safe_web_discovery", "method": "GET", "target": base_url})
        results = None
        cache = None
        cache_key = None
        if settings.redis_url:
            try:
                from redis.asyncio import Redis
                import hashlib
                cache = Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=1)
                cache_key = "aegis:discovery:" + hashlib.sha256(base_url.encode()).hexdigest()
                cached = await cache.get(cache_key)
                if cached:
                    results = json.loads(cached)
                    yield await emit("cache_hit", {"cache": "redis", "ttl_seconds": 60})
            except Exception:
                if cache:
                    await cache.aclose()
                cache, cache_key = None, None
        if results is None:
            results = await discover(base_url)
            if cache and cache_key:
                try:
                    await cache.set(cache_key, json.dumps(results), ex=60)
                    yield await emit("cache_set", {"cache": "redis", "ttl_seconds": 60})
                except Exception:
                    pass
        if cache:
            await cache.aclose()
        yield await emit("tool_completed", {"name": "safe_web_discovery", "results": results})
        prompt = (f"Analyze this authorized local-lab discovery. Target id: {target_id}. "
                  f"Base URL: {base_url}. Passive HTTP discovery: {json.dumps(results)}. "
                  "Use the exact scope_manifest returned by orchestrator_plan for every specialist tool call. "
                  "Call orchestrator_plan first, delegate only its assigned wave using the native task tool, "
                  "then request the next wave until all required specialists are covered within the concurrency limit. "
                  "Update coverage and provide a concise evidence-based assessment.")
        transcript: list[str] = []
        agent_status = "completed"
        if not _model_ready():
            agent_status = "skipped_missing_credentials"
            yield await emit("agent_skipped", {"model": settings.model, "reason": "Configure the provider API key to enable agent analysis."})
        else:
            yield await emit("agent_started", {"model": settings.model, "harness": "deepagents.create_deep_agent"})
        if agent_status == "completed" and settings.checkpoint_database_url:
            from langgraph.checkpoint.postgres import PostgresSaver
            # LangGraph saver uses psycopg URL syntax (postgresql://), not SQLAlchemy's +psycopg form.
            checkpoint_url = settings.checkpoint_database_url.replace("postgresql+psycopg://", "postgresql://")
            with PostgresSaver.from_conn_string(checkpoint_url) as checkpointer:
                checkpointer.setup()
                graph = create_aegis_agent(settings.model, checkpointer=checkpointer)
                async for chunk in graph.astream({"messages": [{"role": "user", "content": prompt}]},
                        config={"configurable": {"thread_id": scan_id}}, stream_mode="updates", subgraphs=True, version="v2"):
                    raw = chunk.get("data", {}) if isinstance(chunk, dict) else {}
                    label = "/".join(str(x) for x in chunk.get("ns", [])) if isinstance(chunk, dict) else "agent"
                    for node, update in raw.items():
                        msgs = update.get("messages", []) if isinstance(update, dict) else []
                        for msg in msgs:
                            content = getattr(msg, "content", "")
                            if content:
                                transcript.append(str(content))
                        yield await emit("agent_update", {"node": str(node), "subagent": label, "update": str(update)[:2000]})
        elif agent_status == "completed":
            graph = create_aegis_agent(settings.model)
            async for chunk in graph.astream({"messages": [{"role": "user", "content": prompt}]},
                    config={"configurable": {"thread_id": scan_id}}, stream_mode="updates", subgraphs=True, version="v2"):
                raw = chunk.get("data", {}) if isinstance(chunk, dict) else {}
                label = "/".join(str(x) for x in chunk.get("ns", [])) if isinstance(chunk, dict) else "agent"
                for node, update in raw.items():
                    if isinstance(update, dict):
                        for msg in update.get("messages", []):
                            content = getattr(msg, "content", "")
                            if content:
                                transcript.append(str(content))
                    yield await emit("agent_update", {"node": str(node), "subagent": label, "update": str(update)[:2000]})
        artifact = {"scan_id": scan_id, "target_id": target_id, "target_url": base_url,
                    "discovery": results, "agent_transcript": transcript,
                    "agent_status": agent_status,
                    "completed_at": datetime.now(timezone.utc).isoformat()}
        artifact_path = persist_artifact(scan_id, artifact)
        with Session(engine) as session:
            scan = session.get(Scan, scan_id)
            scan.status, scan.finished_at, scan.artifact_path = "completed", datetime.now(timezone.utc), artifact_path
            session.add(scan)
            session.commit()
        yield await emit("scan_completed", {"artifact": artifact_path})
    except Exception as exc:
        with Session(engine) as session:
            scan = session.get(Scan, scan_id)
            if scan:
                scan.status, scan.finished_at = "failed", datetime.now(timezone.utc)
                session.add(scan)
                session.commit()
        yield await emit("scan_failed", {"error": f"{type(exc).__name__}: {exc}"})


@app.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, session: Session = Depends(get_session)):
    if session.get(Scan, scan_id) is None:
        raise HTTPException(404, "Scan not found")
    return StreamingResponse(run_scan_events(scan_id), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
