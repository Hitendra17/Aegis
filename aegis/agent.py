import asyncio
import json
import os
import signal
import shutil
import subprocess
import sys
from collections.abc import Mapping
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from deepagents import create_deep_agent
from deepagents.middleware.filesystem import FilesystemMiddleware
from langchain_core.tools import tool

from aegis.authorization import validate_local_lab_url
from aegis.config import settings

ORCHESTRATOR_MAX_CONCURRENCY = 2
ASSESSMENT_TASKS = (
    ("reconnaissance", "Map routes, technologies, forms, APIs, and attack surface."),
    ("scanner", "Run or review authorized ZAP, Nuclei, and targeted checks."),
    ("auth_api", "Review authorization, sessions, API contracts, and business logic."),
    ("injection", "Review inputs, injection paths, and client-side evidence."),
    ("verification_reporting", "Reproduce safe candidate findings, deduplicate, and write an evidence-backed report."),
)


def _no_filesystem_tools() -> FilesystemMiddleware:
    # The model can inspect supplied evidence but cannot execute, write, or delete.
    return FilesystemMiddleware(tools=["read_file"])


def _decode_discovery(discovery_json: str) -> dict[str, Any]:
    """Decode the fixed discovery contract without trusting model-generated code."""
    try:
        value = json.loads(discovery_json)
    except json.JSONDecodeError:
        return {"error": "Discovery payload is not valid JSON."}
    return dict(value) if isinstance(value, Mapping) else {"error": "Discovery payload must be an object."}


def _list(payload: Mapping[str, Any], key: str) -> list[Any]:
    value = payload.get(key, [])
    return value if isinstance(value, list) else []


def _decode_list(value: str) -> list[dict[str, Any]]:
    try:
        decoded = json.loads(value)
    except json.JSONDecodeError:
        return []
    return [dict(item) for item in decoded if isinstance(item, Mapping)] if isinstance(decoded, list) else []


def _scope_manifest(scope_json: str, target_url: str | None = None) -> dict[str, Any]:
    """Validate the common scope contract shared by every specialist tool."""
    try:
        scope = json.loads(scope_json)
    except json.JSONDecodeError:
        return {"error": "A valid scope manifest is required."}
    if not isinstance(scope, Mapping):
        return {"error": "Scope manifest must be a JSON object."}
    permitted_url = scope.get("permitted_target_url")
    if not isinstance(permitted_url, str):
        return {"error": "Scope manifest is missing permitted_target_url."}
    try:
        permitted_url = validate_local_lab_url(permitted_url)
    except ValueError as exc:
        return {"error": f"Scope manifest target is invalid: {exc}"}
    if target_url is not None:
        try:
            requested_url = validate_local_lab_url(target_url)
        except ValueError as exc:
            return {"error": str(exc)}
        if requested_url != permitted_url:
            return {"error": "Requested target does not match the common scope manifest."}
    required = {"permitted_ports", "test_accounts", "scan_intensity", "timeouts", "prohibited_actions"}
    missing = sorted(field for field in required if field not in scope)
    if missing:
        return {"error": f"Scope manifest is missing: {', '.join(missing)}"}
    permitted_ports = scope.get("permitted_ports")
    if not isinstance(permitted_ports, list) or (urlparse(permitted_url).port or 80) not in permitted_ports:
        return {"error": "Scope manifest does not permit the target URL port."}
    return dict(scope)


@tool
def orchestrator_plan(target_id: int, target_url: str, completed_tasks_json: str = "[]",
                      active_tasks_json: str = "[]") -> str:
    """Define scope, assign the four specialists, track coverage, and enforce max concurrency."""
    try:
        scoped_url = validate_local_lab_url(target_url)
    except ValueError as exc:
        return json.dumps({"status": "rejected", "target_id": target_id, "reason": str(exc)})

    def decode_names(value: str) -> set[str]:
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            return set()
        if not isinstance(decoded, list):
            return set()
        return {str(item) for item in decoded}

    completed = decode_names(completed_tasks_json)
    active = decode_names(active_tasks_json)
    known = {name for name, _ in ASSESSMENT_TASKS}
    completed &= known
    active &= known
    available_slots = max(0, ORCHESTRATOR_MAX_CONCURRENCY - len(active))
    pending = [name for name, _ in ASSESSMENT_TASKS if name not in completed and name not in active]
    assignments = pending[:available_slots]
    tasks = [{"name": name, "description": description,
              "status": "completed" if name in completed else "active" if name in active
              else "assigned" if name in assignments else "queued"}
             for name, description in ASSESSMENT_TASKS]
    scope_manifest = {
        "target_id": target_id,
        "permitted_target_url": scoped_url,
        "permitted_ports": [urlparse(scoped_url).port or 80],
        "test_accounts": [],
        "scan_intensity": "baseline",
        "timeouts": {"http_seconds": 5, "scanner_seconds": 30, "max_body_bytes": 1_000_000},
        "prohibited_actions": ["public targets", "credentials", "state-changing requests", "exploit payloads", "unbounded scans"],
    }
    return json.dumps({
        "status": "ready",
        "scope": scope_manifest,
        "scope_manifest": scope_manifest,
        "assignments": assignments,
        "tasks": tasks,
        "coverage": {"required": sorted(known), "completed": sorted(completed),
                     "active": sorted(active), "pending": pending},
        "concurrency": {"limit": ORCHESTRATOR_MAX_CONCURRENCY, "active": len(active),
                         "available_slots": available_slots},
    })


@tool
def reconnaissance_summary(target_id: int, discovery_json: str, scope_json: str = "{}") -> str:
    """Map routes, technologies, forms, APIs, and attack-surface hints from passive discovery."""
    scope = _scope_manifest(scope_json)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    discovery = _decode_discovery(discovery_json)
    routes = [str(link) for link in _list(discovery, "links")]
    forms = [item for item in _list(discovery, "forms") if isinstance(item, Mapping)]
    apis = [route for route in routes if any(marker in route for marker in ("/api/", "/graphql", "/swagger", "/openapi"))]
    return json.dumps({
        "target_id": target_id,
        "routes": routes,
        "technologies": discovery.get("technologies", []),
        "forms": forms,
        "apis": apis,
        "attack_surface": {"route_count": len(routes), "form_count": len(forms), "api_count": len(apis)},
        "scope": scope,
        "limitations": "Only supplied bounded passive discovery is analyzed; no route is guessed.",
    })


@tool
async def run_configured_scanners(target_url: str, scope_json: str = "{}") -> str:
    """Run installed ZAP/Nuclei baseline checks against an authorized local-lab URL only."""
    scope = _scope_manifest(scope_json, target_url)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    try:
        target_url = validate_local_lab_url(target_url)
    except ValueError as exc:
        return json.dumps({"status": "rejected", "reason": str(exc)})

    mode = os.getenv("SCANNER_MODE", os.getenv("AEGIS_SCANNER_MODE", settings.scanner_mode)).lower()
    if mode not in {"subprocess", "container"}:
        return json.dumps({"status": "disabled", "reason": "SCANNER_MODE must be subprocess or container."})

    commands = {
        "zap": [
            ("zap-baseline.py", ["zap-baseline.py", "-t", target_url, "-J", "-"]),
            ("zap.sh", ["zap.sh", "-cmd", "-quickurl", target_url, "-quickout", "-"]),
        ],
        "nuclei": [("nuclei", ["nuclei", "-u", target_url, "-jsonl", "-silent", "-no-interactsh",
                                "-rl", "5", "-timeout", "5", "-retries", "0"])],
    }
    output: dict[str, Any] = {}
    for name, candidates in commands.items():
        executable, args = next(((candidate, argv) for candidate, argv in candidates if shutil.which(candidate)), (None, None))
        if executable is None or args is None:
            output[name] = {"status": "not_installed", "executable": candidates[0][0]}
            continue
        if mode == "container":
            image = os.getenv("SCANNER_CONTAINER_IMAGE", settings.scanner_container_image)
            network = os.getenv("SCANNER_CONTAINER_NETWORK", settings.scanner_container_network)
            if not image or not shutil.which("docker"):
                output[name] = {"status": "container_unavailable", "reason": "SCANNER_CONTAINER_IMAGE and Docker are required."}
                continue
            command = ["docker", "run", "--rm", "--network", network, "--cpus", "1", "--memory", "512m",
                       "--pids-limit", "128", image, *args]
        else:
            command = [shutil.which(executable), *args[1:]]
        try:
            def limit_child() -> None:
                if sys.platform != "win32":
                    import resource
                    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
                    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
                    resource.setrlimit(resource.RLIMIT_FSIZE, (20 * 1024 * 1024, 20 * 1024 * 1024))
            process = await asyncio.create_subprocess_exec(
                *command, stdin=subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, start_new_session=True,
                preexec_fn=limit_child if sys.platform != "win32" else None,
                env={"PATH": os.getenv("PATH", ""), "LANG": "C"})
            stdout_bytes, stderr_bytes = await asyncio.wait_for(process.communicate(), timeout=30)
            stdout = stdout_bytes.decode(errors="replace")
            stderr = stderr_bytes.decode(errors="replace")
            output[name] = {"status": "completed" if process.returncode == 0 else "completed_with_errors",
                            "returncode": process.returncode, "stdout": stdout[-12000:], "stderr": stderr[-4000:],
                            "runner": mode}
        except asyncio.TimeoutError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (AttributeError, ProcessLookupError, PermissionError):
                process.kill()
            await process.wait()
            output[name] = {"status": "timed_out", "timeout_seconds": 30}
        except OSError as exc:
            output[name] = {"status": "failed", "reason": str(exc)}
    return json.dumps({"status": "completed", "target": target_url, "results": output})


@tool
def scanner_summary(target_id: int, discovery_json: str, scope_json: str = "{}") -> str:
    """Review authorized ZAP, Nuclei, and targeted-check results supplied by the runner."""
    scope = _scope_manifest(scope_json)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    discovery = _decode_discovery(discovery_json)
    results = discovery.get("scanner_results", {})
    results = results if isinstance(results, Mapping) else {}
    return json.dumps({
        "target_id": target_id,
        "zap": results.get("zap", {"status": "not_run", "reason": "No authorized ZAP result supplied."}),
        "nuclei": results.get("nuclei", {"status": "not_run", "reason": "No authorized Nuclei result supplied."}),
        "targeted_checks": discovery.get("targeted_checks", []),
        "scope": scope,
        "policy": "The model may request only the allowlisted local runner; findings are reported with tool output and status.",
    })


@tool
def auth_api_summary(target_id: int, discovery_json: str, scope_json: str = "{}") -> str:
    """Review authorization, session, API-contract, and business-logic evidence."""
    scope = _scope_manifest(scope_json)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    discovery = _decode_discovery(discovery_json)
    return json.dumps({
        "target_id": target_id,
        "authorization": discovery.get("authorization", {"status": "not_assessed"}),
        "sessions": discovery.get("sessions", {"status": "not_assessed"}),
        "api_contracts": discovery.get("api_contracts", []),
        "business_logic": discovery.get("business_logic", []),
        "scope": scope,
        "limitations": "No credentials, state-changing requests, or privilege changes are attempted.",
    })


@tool
def injection_summary(target_id: int, discovery_json: str, scope_json: str = "{}") -> str:
    """Review bounded input, injection-path, and client-side evidence without payloads."""
    scope = _scope_manifest(scope_json)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    discovery = _decode_discovery(discovery_json)
    return json.dumps({
        "target_id": target_id,
        "inputs": discovery.get("inputs", []),
        "injection_paths": discovery.get("injection_paths", []),
        "client_side": discovery.get("client_side", []),
        "scope": scope,
        "status": "review_only",
        "limitations": "No exploit payloads or mutation requests are generated or sent.",
    })


@tool
def verify_candidate_findings(target_url: str, findings_json: str, scope_json: str = "{}") -> str:
    """Reproduce candidate findings with bounded same-origin GETs and no payloads or credentials."""
    scope = _scope_manifest(scope_json, target_url)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    try:
        scoped_url = validate_local_lab_url(target_url)
    except ValueError as exc:
        return json.dumps({"status": "rejected", "reason": str(exc)})

    origin = urlparse(scoped_url)
    findings = _decode_list(findings_json)
    results: list[dict[str, Any]] = []
    with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
        for finding in findings[:50]:
            candidate_url = finding.get("reproduction_url")
            if not isinstance(candidate_url, str) or not candidate_url:
                results.append({"title": finding.get("title"), "status": "not_reproduced",
                                "reason": "No explicit safe reproduction URL supplied."})
                continue
            request_url = urljoin(scoped_url + "/", candidate_url)
            parsed = urlparse(request_url)
            if parsed.scheme != origin.scheme or parsed.netloc != origin.netloc or parsed.query:
                results.append({"title": finding.get("title"), "status": "rejected",
                                "reason": "Reproduction URL is outside the registered origin or contains a query string."})
                continue
            try:
                response = client.get(request_url, headers={"User-Agent": "Aegis-Verification/0.1"})
                marker = finding.get("evidence_marker")
                marker_found = isinstance(marker, str) and marker in response.text[:1_000_000]
                results.append({"title": finding.get("title"), "url": request_url,
                                "status": "reproduced" if marker_found or response.status_code >= 500 else "not_reproduced",
                                "reproducible_request": {"method": "GET", "url": request_url},
                                "observed_response": {"status_code": response.status_code,
                                                       "content_type": response.headers.get("content-type"),
                                                       "bytes_read": len(response.content)},
                                "impact_evidence": "Configured evidence marker observed." if marker_found else
                                f"Observed HTTP status {response.status_code}.",
                                "severity_rationale": finding.get("severity_rationale"),
                                "remediation": finding.get("remediation"),
                                "status_code": response.status_code, "bytes_read": len(response.content),
                                "evidence_marker_found": marker_found})
            except httpx.HTTPError as exc:
                results.append({"title": finding.get("title"), "url": request_url,
                                "status": "verification_error", "reason": type(exc).__name__})
    return json.dumps({"status": "completed", "target": scoped_url, "scope": scope, "results": results})


@tool
def verification_report(findings_json: str, verification_json: str = "[]", scope_json: str = "{}") -> str:
    """Deduplicate candidate findings and produce evidence, confidence, and remediation guidance."""
    scope = _scope_manifest(scope_json)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    findings = _decode_list(findings_json)
    verification = _decode_list(verification_json)
    verification_by_title = {str(item.get("title")): item for item in verification}
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings[:200]:
        title = str(finding.get("title", "Untitled finding")).strip()
        endpoint = str(finding.get("endpoint", finding.get("url", ""))).strip()
        category = str(finding.get("category", "unknown")).strip().lower()
        key = (title.casefold(), endpoint.casefold(), category)
        current = unique.setdefault(key, {"title": title, "endpoint": endpoint, "category": category,
                                          "severity": finding.get("severity", "info"),
                                          "severity_rationale": finding.get("severity_rationale"), "evidence": [],
                                          "sources": [], "duplicate_count": 0})
        current["duplicate_count"] += 1
        for field in ("evidence", "source", "scanner"):
            value = finding.get(field)
            if value and value not in current["evidence"] and field == "evidence":
                current["evidence"].append(value)
            if value and field != "evidence" and value not in current["sources"]:
                current["sources"].append(value)
        result = verification_by_title.get(title)
        if result:
            current["verification"] = result
    remediation = {
        "injection": "Use context-aware output encoding and parameterized queries; add regression tests.",
        "auth_api": "Enforce server-side authorization on every object and document the API contract.",
        "scanner": "Apply the scanner-specific fix and verify the response after deployment.",
        "reconnaissance": "Confirm whether the exposed route or technology is necessary; reduce unnecessary surface.",
        "unknown": "Reproduce with an authorized test case, identify the root cause, and add a regression test.",
    }
    required_confirmation_fields = ("reproducible_request", "observed_response", "impact_evidence",
                                     "severity_rationale", "remediation")
    for item in unique.values():
        verification_result = item.get("verification", {})
        if not isinstance(verification_result, Mapping):
            verification_result = {}
        item["remediation"] = verification_result.get("remediation") or remediation.get(item["category"], remediation["unknown"])
        for field in required_confirmation_fields[:-1]:
            if verification_result.get(field):
                item[field] = verification_result[field]
        missing = [field for field in required_confirmation_fields if not item.get(field)]
        reproduced = verification_result.get("status") == "reproduced"
        item["confirmed"] = reproduced and not missing
        item["status"] = "confirmed" if item["confirmed"] else "scanner_alert_only" if not reproduced else "unconfirmed"
        item["missing_confirmation_fields"] = missing
        item["confidence"] = 1.0 if item["confirmed"] else 0.5 if item["evidence"] else 0.2
    report_findings = list(unique.values())
    return json.dumps({"status": "completed", "summary": {"candidates": len(findings),
                       "unique_findings": len(report_findings), "duplicates_removed": len(findings) - len(report_findings),
                       "confirmed": sum(item["confirmed"] for item in report_findings),
                       "scanner_alerts_not_confirmed": sum(item["status"] == "scanner_alert_only" for item in report_findings)},
                       "findings": report_findings,
                       "scope": scope,
                       "limitations": "Only supplied evidence and bounded same-origin GET reproductions are considered."})


@tool
def web_discovery_summary(target_id: int, discovery_json: str, scope_json: str = "{}") -> str:
    """Summarize bounded passive HTTP discovery for a registered target."""
    scope = _scope_manifest(scope_json)
    if "error" in scope:
        return json.dumps({"status": "rejected", **scope})
    discovery = _decode_discovery(discovery_json)
    return json.dumps({"target_id": target_id, "status_code": discovery.get("status_code"),
                       "headers": discovery.get("headers", {}), "title": discovery.get("title"),
                       "bytes_read": discovery.get("bytes_read"), "scope": scope})


def create_aegis_agent(model: str, checkpointer=None):
    """Construct the authorization-first Deep Agents graph with five specialists."""
    return create_deep_agent(
        model=model,
        tools=[orchestrator_plan, reconnaissance_summary, scanner_summary, auth_api_summary, injection_summary,
               web_discovery_summary],
        system_prompt=("You are Aegis, an authorization-first security assessment coordinator. "
                       "Only analyze the supplied registered local lab target and bounded discovery data. "
                       "Do not suggest exploitation, credentials, mutation, shell use, or any public target. "
                       "Call orchestrator_plan first to define scope and assignments. "
                       "Pass its exact scope_manifest JSON to every specialist tool. "
                       "Delegate only the tasks currently assigned by orchestrator_plan, wait for that wave, "
                       "then call orchestrator_plan with completed tasks for the next wave. "
                       "Never exceed its concurrency limit, and use it again to report final coverage. "
                       "Report evidence and uncertainty; do not invent vulnerabilities. "
                       "Your final response MUST include exactly one <aegis-findings> JSON block with the shape "
                       "{\"findings\":[{\"title\":\"...\",\"category\":\"...\",\"endpoint\":\"...\","
                       "\"severity\":\"info|low|medium|high|critical\",\"confidence\":0.0,\"evidence\":\"...\","
                       "\"verified\":false,\"severity_rationale\":\"...\",\"remediation\":\"...\"}]}. "
                       "Use an empty findings list when evidence is insufficient; never invent a finding. "
                       "Also include exactly one <aegis-coverage> JSON block with every completed task name."),
        middleware=[_no_filesystem_tools()],
        subagents=[
            {"name": "reconnaissance", "description": "Map routes, technologies, forms, APIs, and attack surface.",
             "system_prompt": "Use the exact scope manifest from orchestrator_plan on every tool call. Analyze only supplied local-lab discovery; do not make out-of-scope requests or infer unsupported facts.",
             "tools": [reconnaissance_summary], "middleware": [_no_filesystem_tools()]},
            {"name": "scanner", "description": "Run local-only ZAP/Nuclei checks and review targeted results.",
             "system_prompt": "Use the exact scope manifest from orchestrator_plan. Run only the allowlisted scanner tool against its permitted local lab target, then review its output. Never target public hosts.",
             "tools": [run_configured_scanners, scanner_summary], "middleware": [_no_filesystem_tools()]},
            {"name": "auth_api", "description": "Investigate authorization, sessions, API contracts, and business logic.",
             "system_prompt": "Use the exact scope manifest from orchestrator_plan. Review supplied evidence only. Never use credentials or state-changing requests.",
             "tools": [auth_api_summary], "middleware": [_no_filesystem_tools()]},
            {"name": "injection", "description": "Review inputs, injection paths, and client-side evidence.",
             "system_prompt": "Use the exact scope manifest from orchestrator_plan. Review supplied evidence only. Do not generate or send exploit payloads.",
             "tools": [injection_summary], "middleware": [_no_filesystem_tools()]},
            {"name": "verification_reporting", "description": "Reproduce safe findings, remove duplicates, and produce evidence-backed remediation reports.",
             "system_prompt": "Use the exact scope manifest from orchestrator_plan. Verify only with explicit same-origin GET URLs, deduplicate by finding identity, preserve evidence, and require every confirmed finding to include a reproducible request, observed response, impact evidence, severity rationale, and remediation. Scanner alerts alone are unconfirmed. Never send payloads, credentials, or mutation requests.",
             "tools": [verify_candidate_findings, verification_report], "middleware": [_no_filesystem_tools()]},
        ],
        checkpointer=checkpointer,
    )
