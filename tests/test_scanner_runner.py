import asyncio
import json

from aegis.agent import run_configured_scanners


def test_scanner_runner_is_disabled_without_explicit_isolation_mode(monkeypatch):
    monkeypatch.setenv("SCANNER_MODE", "disabled")
    scope = json.dumps({
        "permitted_target_url": "http://lab:8001",
        "permitted_ports": [8001],
        "test_accounts": [],
        "scan_intensity": "baseline",
        "timeouts": {},
        "prohibited_actions": [],
    })
    result = json.loads(asyncio.run(run_configured_scanners.ainvoke({"target_url": "http://lab:8001", "scope_json": scope})))
    assert result["status"] == "disabled"
