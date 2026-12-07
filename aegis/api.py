import asyncio
from contextlib import asynccontextmanager
import hmac
import json
import math
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Depends, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, or_, update
from sqlmodel import Session, select

from aegis.agent import ASSESSMENT_TASKS, create_aegis_agent
from aegis.artifacts import persist_artifact
from aegis.authorization import validate_local_lab_url
from aegis.db import init_db, session_scope
from aegis.discovery import discover
from aegis.models import AuditEvent, Finding, Scan, ScanEvent, Target, User
from aegis.config import settings
from aegis.security import generate_api_key, hash_api_key, verify_api_key, verify_oidc_token

_worker_wakeup = asyncio.Event()
_worker_stop = asyncio.Event()
_worker_task: asyncio.Task | None = None
_rate_window: dict[str, tuple[float, int]] = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _worker_task
    init_db()
    _worker_stop.clear()
    _worker_task = asyncio.create_task(_scan_worker_loop())
    try:
        yield
    finally:
        _worker_stop.set()
        _worker_wakeup.set()
        if _worker_task:
            await _worker_task
            _worker_task = None


app = FastAPI(title="Aegis API", version="0.1.0", lifespan=lifespan)


def get_session():
    yield from session_scope()


class TargetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    base_url: str
    authorization_confirmed: bool


class UserRequest(BaseModel):
    owner_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")


class UserRoleRequest(BaseModel):
    role: str = Field(default="member", pattern=r"^(member|admin)$")


def current_owner(x_api_key: str | None = Header(default=None), authorization: str | None = Header(default=None),
                  x_owner_id: str | None = Header(default=None),
                  session: Session = Depends(get_session)) -> str:
    """Authenticate API callers when configured and return their tenant identity."""
    oidc_configured = bool(settings.oidc_issuer and settings.oidc_audience and settings.oidc_jwks_url)
    if settings.require_api_key and not x_api_key and not oidc_configured:
        raise HTTPException(401, "Valid X-API-Key is required")
    if settings.oidc_issuer and settings.oidc_audience and settings.oidc_jwks_url:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Bearer OIDC token is required")
        try:
            owner = verify_oidc_token(authorization[7:].strip(), settings.oidc_issuer,
                                      settings.oidc_audience, settings.oidc_jwks_url)
        except Exception as exc:
            raise HTTPException(401, f"OIDC authentication failed: {type(exc).__name__}") from exc
        if x_owner_id and x_owner_id != owner:
            raise HTTPException(403, "X-Owner-ID does not match the OIDC tenant")
        _enforce_rate_limit(owner)
        return owner
    x_owner_id = x_owner_id or "local"
    if len(x_owner_id) > 100 or any(char.isspace() for char in x_owner_id):
        raise HTTPException(400, "X-Owner-ID must be a non-empty token without whitespace")
    if not settings.require_api_key:
        _enforce_rate_limit(x_owner_id)
        return x_owner_id
    user = session.exec(select(User).where(User.owner_id == x_owner_id, User.active == True)).first()  # noqa: E712
    if user is None or not verify_api_key(x_api_key, user.api_key_hash):
        raise HTTPException(401, "Invalid API key or owner")
    _enforce_rate_limit(user.owner_id)
    return user.owner_id


def _enforce_rate_limit(owner_id: str) -> None:
    now = time.monotonic()
    window, count = _rate_window.get(owner_id, (now, 0))
    if now - window >= 60:
        window, count = now, 0
    count += 1
    _rate_window[owner_id] = (window, count)
    if count > settings.api_rate_limit_per_minute:
        raise HTTPException(429, "API rate limit exceeded")


def _audit(session: Session, owner_id: str, action: str, resource_type: str,
           resource_id: str | None = None, metadata: dict[str, Any] | None = None) -> None:
    session.add(AuditEvent(owner_id=owner_id, action=action, resource_type=resource_type,
                           resource_id=resource_id, metadata_json=json.dumps(metadata or {})))


def _require_admin_key(x_api_key: str | None) -> None:
    if not settings.api_key or not x_api_key or not hmac.compare_digest(x_api_key, settings.api_key):
        raise HTTPException(403, "Bootstrap administrator API key is required")


@app.post("/users", status_code=201)
def provision_user(request: UserRequest, x_api_key: str | None = Header(default=None), session: Session = Depends(get_session)):
    _require_admin_key(x_api_key)
    if session.exec(select(User).where(User.owner_id == request.owner_id)).first():
        raise HTTPException(409, "Owner already exists")
    secret = generate_api_key()
    session.add(User(id=str(uuid.uuid4()), owner_id=request.owner_id, api_key_hash=hash_api_key(secret)))
    _audit(session, "user.provision", "user", request.owner_id)
    session.commit()
    return {"owner_id": request.owner_id, "api_key": secret}


@app.post("/users/{owner_id}/rotate-key")
def rotate_user_key(owner_id: str, x_api_key: str | None = Header(default=None), session: Session = Depends(get_session)):
    _require_admin_key(x_api_key)
    user = session.exec(select(User).where(User.owner_id == owner_id)).first()
    if user is None:
        raise HTTPException(404, "Owner not found")
    secret = generate_api_key()
    user.api_key_hash = hash_api_key(secret)
    user.active = True
    _audit(session, "user.rotate_key", "user", owner_id)
    session.add(user)
    session.commit()
    return {"owner_id": owner_id, "api_key": secret}


@app.post("/users/{owner_id}/disable")
def disable_user(owner_id: str, x_api_key: str | None = Header(default=None), session: Session = Depends(get_session)):
    _require_admin_key(x_api_key)
    user = session.exec(select(User).where(User.owner_id == owner_id)).first()
    if user is None:
        raise HTTPException(404, "Owner not found")
    user.active = False
    _audit(session, "user.disable", "user", owner_id)
    session.add(user)
    session.commit()
    return {"owner_id": owner_id, "active": False}


@app.post("/users/{owner_id}/role")
def set_user_role(owner_id: str, request: UserRoleRequest, x_api_key: str | None = Header(default=None),
                  session: Session = Depends(get_session)):
    _require_admin_key(x_api_key)
    user = session.exec(select(User).where(User.owner_id == owner_id)).first()
    if user is None:
        raise HTTPException(404, "Owner not found")
    user.role = request.role
    _audit(session, "user.set_role", "user", owner_id, {"role": request.role})
    session.add(user)
    session.commit()
    return {"owner_id": owner_id, "role": user.role}


@app.get("/health")
def health():
    return {"status": "ok", "deepagents": True, "model": settings.model,
            "model_configured": _model_ready(), "api_auth_required": settings.require_api_key}


@app.post("/targets", status_code=201)
def register_target(request: TargetRequest, owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    if not request.authorization_confirmed:
        raise HTTPException(400, "Explicit authorization confirmation is required")
    try:
        url = validate_local_lab_url(request.base_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    target = Target(name=request.name, base_url=url, authorization_confirmed=True, owner_id=owner_id)
    session.add(target)
    session.commit()
    session.refresh(target)
    _audit(session, owner_id, "target.register", "target", str(target.id))
    session.commit()
    session.refresh(target)
    return target


@app.get("/targets")
def list_targets(owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    return session.exec(select(Target).where(Target.owner_id == owner_id).order_by(Target.id.desc())).all()


@app.post("/scans", status_code=201)
def create_scan(target_id: int, owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    target = session.get(Target, target_id)
    if target is None or target.owner_id != owner_id or not target.authorization_confirmed:
        raise HTTPException(404, "Authorized registered target not found")
    scan = Scan(id=str(uuid.uuid4()), target_id=target_id)
    session.add(scan)
    session.commit()
    session.refresh(scan)
    _audit(session, owner_id, "scan.create", "scan", scan.id)
    session.commit()
    session.refresh(scan)
    return scan.model_dump()


@app.get("/scans")
def list_scans(owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    return session.exec(select(Scan).join(Target).where(Target.owner_id == owner_id).order_by(Scan.created_at.desc())).all()


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str, owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    target = session.get(Target, scan.target_id) if scan else None
    if scan is None or target is None or target.owner_id != owner_id:
        raise HTTPException(404, "Scan not found")
    return {"scan": scan, "findings": session.exec(select(Finding).where(Finding.scan_id == scan_id)).all()}


@app.get("/scans/{scan_id}/artifact")
def get_artifact(scan_id: str, owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    target = session.get(Target, scan.target_id) if scan else None
    artifact_root = Path(settings.artifact_dir).resolve()
    artifact_path = Path(scan.artifact_path).resolve() if scan and scan.artifact_path else None
    if (scan is None or target is None or target.owner_id != owner_id or artifact_path is None
            or artifact_root not in artifact_path.parents or not artifact_path.exists()):
        raise HTTPException(404, "Artifact not available")
    return json.loads(artifact_path.read_text(encoding="utf-8"))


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


def _extract_findings(transcript: list[str]) -> list[dict[str, Any]]:
    """Extract only the agent's explicit structured report, never arbitrary prose."""
    for message in reversed(transcript):
        start_marker, end_marker = "<aegis-findings>", "</aegis-findings>"
        start = message.find(start_marker)
        end = message.find(end_marker, start + len(start_marker)) if start >= 0 else -1
        if start < 0 or end < 0:
            continue
        try:
            payload = json.loads(message[start + len(start_marker):end].strip())
        except json.JSONDecodeError:
            return []
        values = payload.get("findings", []) if isinstance(payload, dict) else []
        if not isinstance(values, list):
            return []
        normalized = []
        for value in values[:200]:
            if not isinstance(value, dict) or not str(value.get("title", "")).strip():
                continue
            try:
                confidence = float(value.get("confidence", 0.2))
            except (TypeError, ValueError):
                confidence = 0.2
            if not math.isfinite(confidence):
                confidence = 0.2
            normalized.append({
                "title": str(value["title"]).strip(),
                "category": str(value.get("category", "unknown")).strip().lower() or "unknown",
                "endpoint": str(value.get("endpoint", "")).strip(),
                "severity": str(value.get("severity", "info")).strip().lower() or "info",
                "confidence": max(0.0, min(1.0, confidence)),
                "evidence": str(value.get("evidence", "")).strip(),
                "verified": bool(value.get("verified", False)),
                "severity_rationale": value.get("severity_rationale"),
                "remediation": value.get("remediation"),
            })
        return normalized
    return []


def _validate_agent_contract(transcript: list[str], executed_specialists: set[str] | None = None) -> tuple[bool, list[str]]:
    required = {name for name, _ in ASSESSMENT_TASKS}
    for message in reversed(transcript):
        start_marker, end_marker = "<aegis-coverage>", "</aegis-coverage>"
        start = message.find(start_marker)
        end = message.find(end_marker, start + len(start_marker)) if start >= 0 else -1
        if start < 0 or end < 0:
            continue
        try:
            payload = json.loads(message[start + len(start_marker):end].strip())
        except json.JSONDecodeError:
            return False, []
        completed = payload.get("completed", []) if isinstance(payload, dict) else []
        completed = sorted({str(item) for item in completed}) if isinstance(completed, list) else []
        findings_valid = False
        for candidate in reversed(transcript):
            fs, fe = "<aegis-findings>", "</aegis-findings>"
            fstart = candidate.find(fs)
            fend = candidate.find(fe, fstart + len(fs)) if fstart >= 0 else -1
            if fstart >= 0 and fend >= 0:
                try:
                    findings_payload = json.loads(candidate[fstart + len(fs):fend].strip())
                    findings_valid = isinstance(findings_payload, dict) and isinstance(findings_payload.get("findings"), list)
                except json.JSONDecodeError:
                    findings_valid = False
                break
        specialists_valid = executed_specialists is None or required.issubset(executed_specialists)
        return set(completed) == required and findings_valid and specialists_valid, completed
    return False, []


_scan_tasks: dict[str, asyncio.Task] = {}


class ScanCancelled(Exception):
    pass


async def _scan_cancelled(scan_id: str) -> bool:
    from aegis.db import engine
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        return scan is None or scan.cancel_requested


async def _acquire_distributed_lock(scan_id: str):
    if not settings.redis_url:
        return None
    from redis.asyncio import Redis
    client = Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=1)
    try:
        acquired = await client.set(f"aegis:scan-lock:{scan_id}", "1", ex=max(settings.scan_lease_seconds, settings.scan_timeout_seconds), nx=True)
    except Exception:
        await client.aclose()
        return None
    if not acquired:
        await client.aclose()
        raise RuntimeError("Scan is already running on another worker")
    return client


async def _save_scan_state(scan_id: str, status: str, **values: Any) -> None:
    from aegis.db import engine
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        if scan:
            scan.status = status
            for key, value in values.items():
                setattr(scan, key, value)
            session.add(scan)
            session.commit()


async def _execute_scan(scan_id: str, worker_id: str) -> None:
    from aegis.db import engine
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        target = session.get(Target, scan.target_id) if scan else None
        if scan is None or target is None or not target.authorization_confirmed:
            raise RuntimeError("Authorized target not found")
        base_url, target_id = target.base_url, target.id

    async def emit(kind: str, payload: dict[str, Any]) -> None:
        await _save_event(scan_id, kind, payload)

    async def check_cancel() -> None:
        if await _scan_cancelled(scan_id):
            raise ScanCancelled()

    await emit("scan_started", {"scan_id": scan_id, "target_id": target_id, "worker_id": worker_id})
    await check_cancel()
    await emit("tool_started", {"name": "safe_web_discovery", "method": "GET", "target": base_url})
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
                await emit("cache_hit", {"cache": "redis", "ttl_seconds": 60})
        except Exception:
            if cache:
                await cache.aclose()
            cache, cache_key = None, None
    if results is None:
        results = await discover(base_url)
        if cache and cache_key:
            try:
                await cache.set(cache_key, json.dumps(results), ex=60)
                await emit("cache_set", {"cache": "redis", "ttl_seconds": 60})
            except Exception:
                pass
    if cache:
        await cache.aclose()
    await emit("tool_completed", {"name": "safe_web_discovery", "results": results})
    await check_cancel()
    prompt = (f"Analyze this authorized local-lab discovery. Target id: {target_id}. Base URL: {base_url}. "
               f"Passive HTTP discovery: {json.dumps(results)}. Use the exact scope_manifest returned by "
               "orchestrator_plan for every specialist tool call. Call orchestrator_plan first, execute only "
               "assigned tasks, then request the next wave until all specialists are covered. End with exactly "
               "one <aegis-coverage> JSON block containing the completed task names and one <aegis-findings> "
               "JSON block containing a findings array.")
    transcript: list[str] = []
    executed_specialists: set[str] = set()
    agent_status = "completed"
    if not _model_ready():
        agent_status = "skipped_missing_credentials"
        await emit("agent_skipped", {"model": settings.model, "reason": "Configure the provider API key."})
    else:
        await emit("agent_started", {"model": settings.model, "harness": "deepagents.create_deep_agent"})
        if settings.checkpoint_database_url:
            from langgraph.checkpoint.postgres import PostgresSaver
            checkpoint_url = settings.checkpoint_database_url.replace("postgresql+psycopg://", "postgresql://")
            with PostgresSaver.from_conn_string(checkpoint_url) as checkpointer:
                checkpointer.setup()
                graph = create_aegis_agent(settings.model, checkpointer=checkpointer)
                stream = graph.astream({"messages": [{"role": "user", "content": prompt}]},
                    config={"configurable": {"thread_id": scan_id}}, stream_mode="updates", subgraphs=True, version="v2")
                async for chunk in stream:
                    await check_cancel()
                    _collect_agent_update(chunk, transcript, executed_specialists)
                    await emit("agent_update", {"node": str(chunk.get("data", {})), "subagent": str(chunk.get("ns", [])), "update": str(chunk)[:2000]})
        else:
            graph = create_aegis_agent(settings.model)
            stream = graph.astream({"messages": [{"role": "user", "content": prompt}]},
                config={"configurable": {"thread_id": scan_id}}, stream_mode="updates", subgraphs=True, version="v2")
            async for chunk in stream:
                await check_cancel()
                _collect_agent_update(chunk, transcript, executed_specialists)
                await emit("agent_update", {"node": str(chunk.get("data", {})), "subagent": str(chunk.get("ns", [])), "update": str(chunk)[:2000]})
    contract_ok, completed_tasks = (_validate_agent_contract(transcript, executed_specialists)
                                    if agent_status == "completed" else (True, []))
    if agent_status == "completed" and not contract_ok:
        agent_status = "contract_failed"
        await emit("agent_contract_failed", {"required": [name for name, _ in ASSESSMENT_TASKS],
                                              "completed": completed_tasks})
    findings = _extract_findings(transcript) if contract_ok else []
    with Session(engine) as session:
        for finding in findings:
            session.add(Finding(scan_id=scan_id, title=finding["title"], category=finding["category"],
                                endpoint=finding["endpoint"], severity=finding["severity"],
                                confidence=finding["confidence"], evidence=finding["evidence"],
                                verified=finding["verified"], severity_rationale=finding.get("severity_rationale"),
                                remediation=finding.get("remediation")))
        session.commit()
    artifact = {"scan_id": scan_id, "target_id": target_id, "target_url": base_url,
                "discovery": results, "agent_transcript": transcript, "findings": findings,
                "agent_status": agent_status, "completed_at": datetime.now(timezone.utc).isoformat()}
    artifact_path = persist_artifact(scan_id, artifact)
    await _save_scan_state(scan_id, "completed", finished_at=datetime.now(timezone.utc),
                           artifact_path=artifact_path, lease_expires_at=None)
    await emit("scan_completed", {"artifact": artifact_path})


def _collect_agent_update(chunk: Any, transcript: list[str], executed_specialists: set[str] | None = None) -> None:
    if executed_specialists is not None and isinstance(chunk, dict):
        namespaces = chunk.get("ns", [])
        known = {name for name, _ in ASSESSMENT_TASKS}
        if isinstance(namespaces, list):
            for item in namespaces:
                value = str(item)
                executed_specialists.update(name for name in known
                                            if value == name or value.startswith(f"{name}:") or value.endswith(f"/{name}"))
        raw = chunk.get("data", {})
        if isinstance(raw, dict):
            executed_specialists.update(name for name in known if name in {str(key) for key in raw})
    raw = chunk.get("data", {}) if isinstance(chunk, dict) else {}
    if not isinstance(raw, dict):
        return
    for update in raw.values():
        if not isinstance(update, dict):
            continue
        for message in update.get("messages", []):
            content = getattr(message, "content", "")
            if content:
                transcript.append(str(content))


async def _run_scan_guarded(scan_id: str, worker_id: str) -> None:
    lock = None
    heartbeat = None
    try:
        lock = await _acquire_distributed_lock(scan_id)
        async def renew_lease() -> None:
            from aegis.db import engine
            while True:
                await asyncio.sleep(max(5, settings.scan_lease_seconds // 3))
                with Session(engine) as session:
                    scan = session.get(Scan, scan_id)
                    if scan is None or scan.worker_id != worker_id or scan.status != "running":
                        return
                    scan.lease_expires_at = datetime.fromtimestamp(
                        datetime.now(timezone.utc).timestamp() + settings.scan_lease_seconds, tz=timezone.utc)
                    session.add(scan)
                    session.commit()
                if lock:
                    await lock.expire(f"aegis:scan-lock:{scan_id}", max(settings.scan_lease_seconds, settings.scan_timeout_seconds))
        heartbeat = asyncio.create_task(renew_lease())
        await asyncio.wait_for(_execute_scan(scan_id, worker_id), timeout=settings.scan_timeout_seconds)
    except ScanCancelled:
        await _save_scan_state(scan_id, "cancelled", finished_at=datetime.now(timezone.utc), lease_expires_at=None)
        await _save_event(scan_id, "scan_cancelled", {"scan_id": scan_id})
    except asyncio.TimeoutError:
        await _save_scan_state(scan_id, "timed_out", finished_at=datetime.now(timezone.utc), lease_expires_at=None)
        await _save_event(scan_id, "scan_timed_out", {"timeout_seconds": settings.scan_timeout_seconds})
    except Exception as exc:
        await _save_scan_state(scan_id, "failed", finished_at=datetime.now(timezone.utc), lease_expires_at=None)
        await _save_event(scan_id, "scan_failed", {"error": f"{type(exc).__name__}: {exc}"})
    finally:
        if heartbeat:
            heartbeat.cancel()
        if lock:
            await lock.delete(f"aegis:scan-lock:{scan_id}")
            await lock.aclose()
        _scan_tasks.pop(scan_id, None)


def _claim_next_scan() -> tuple[str, str] | None:
    """Atomically claim one queued or expired scan from the database queue."""
    from aegis.db import engine
    now = datetime.now(timezone.utc)
    worker_id = str(uuid.uuid4())
    with Session(engine) as session:
        candidate = session.exec(select(Scan).where(
            or_(Scan.status == "queued", and_(Scan.status == "running", Scan.lease_expires_at < now))
        ).order_by(Scan.created_at).limit(1)).first()
        if candidate is None:
            return None
        lease = datetime.fromtimestamp(now.timestamp() + settings.scan_lease_seconds, tz=timezone.utc)
        result = session.exec(update(Scan).where(
            Scan.id == candidate.id,
            or_(Scan.status == "queued", and_(Scan.status == "running", Scan.lease_expires_at < now)),
        ).values(status="running", started_at=now, lease_expires_at=lease,
                 worker_id=worker_id, cancel_requested=False))
        if result.rowcount != 1:
            return None
        session.commit()
        return candidate.id, worker_id


async def _scan_worker_loop() -> None:
    """Database-backed worker loop; another API process can safely reclaim expired leases."""
    while not _worker_stop.is_set():
        try:
            claim = _claim_next_scan()
        except Exception:
            await asyncio.sleep(settings.worker_poll_seconds)
            continue
        if claim:
            scan_id, worker_id = claim
            _scan_tasks[scan_id] = asyncio.create_task(_run_scan_guarded(scan_id, worker_id))
            continue
        try:
            await asyncio.wait_for(_worker_wakeup.wait(), timeout=settings.worker_poll_seconds)
            _worker_wakeup.clear()
        except asyncio.TimeoutError:
            pass


@app.post("/scans/{scan_id}/start", status_code=202)
async def start_scan(scan_id: str, owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    target = session.get(Target, scan.target_id) if scan else None
    if scan is None or target is None or target.owner_id != owner_id:
        raise HTTPException(404, "Scan not found")
    if scan.status in {"completed", "failed", "cancelled", "timed_out"}:
        raise HTTPException(409, "Scan is already finished")
    now = datetime.now(timezone.utc)
    result = session.exec(update(Scan).where(
        Scan.id == scan_id,
        or_(Scan.status == "queued", and_(Scan.status == "running", Scan.lease_expires_at < now)),
    ).values(status="queued", worker_id=None, lease_expires_at=None, cancel_requested=False))
    if result.rowcount != 1:
        raise HTTPException(409, "Scan is already running or was claimed by another worker")
    session.commit()
    scan = session.get(Scan, scan_id)
    _audit(session, owner_id, "scan.start", "scan", scan_id)
    session.commit()
    session.refresh(scan)
    _worker_wakeup.set()
    return scan.model_dump()


@app.post("/scans/{scan_id}/cancel", status_code=202)
async def cancel_scan(scan_id: str, owner_id: str = Depends(current_owner), session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    target = session.get(Target, scan.target_id) if scan else None
    if scan is None or target is None or target.owner_id != owner_id:
        raise HTTPException(404, "Scan not found")
    if scan.status in {"completed", "failed", "cancelled", "timed_out"}:
        return scan.model_dump()
    scan.cancel_requested = True
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.finished_at = datetime.now(timezone.utc)
    session.add(scan)
    session.commit()
    _audit(session, owner_id, "scan.cancel", "scan", scan_id)
    session.commit()
    session.refresh(scan)
    return scan.model_dump()


@app.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, owner_id: str = Depends(current_owner), last_event_id: int = Header(default=0, alias="Last-Event-ID"), session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    target = session.get(Target, scan.target_id) if scan else None
    if scan is None or target is None or target.owner_id != owner_id:
        raise HTTPException(404, "Scan not found")

    async def stream_events():
        from aegis.db import engine
        cursor = last_event_id
        while True:
            with Session(engine) as event_session:
                events = event_session.exec(select(ScanEvent).where(ScanEvent.scan_id == scan_id, ScanEvent.id > cursor).order_by(ScanEvent.id)).all()
                current = event_session.get(Scan, scan_id)
            for event in events:
                cursor = event.id or cursor
                yield f"id: {cursor}\nevent: {event.event_type}\ndata: {event.payload}\n\n"
            if current and current.status in {"completed", "failed", "cancelled", "timed_out"} and not events:
                break
            await asyncio.sleep(0.5)

    return StreamingResponse(stream_events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
