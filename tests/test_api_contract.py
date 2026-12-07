import json

from aegis.agent import ASSESSMENT_TASKS
from aegis.api import _extract_findings, _validate_agent_contract, app


def test_agent_contract_requires_all_specialists():
    completed = [name for name, _ in ASSESSMENT_TASKS]
    transcript = [
        f'<aegis-coverage>{{"completed": {json.dumps(completed)}}}</aegis-coverage>',
        '<aegis-findings>{"findings": []}</aegis-findings>',
    ]
    assert _validate_agent_contract(transcript, set(completed)) == (True, sorted(completed))


def test_agent_contract_rejects_claimed_but_unexecuted_specialists():
    completed = [name for name, _ in ASSESSMENT_TASKS]
    transcript = [
        f'<aegis-coverage>{{"completed": {json.dumps(completed)}}}</aegis-coverage>',
        '<aegis-findings>{"findings": []}</aegis-findings>',
    ]
    assert _validate_agent_contract(transcript, {completed[0]})[0] is False


def test_findings_are_normalized_and_confidence_is_bounded():
    transcript = ['<aegis-findings>{"findings":[{"title":"x","confidence":9,"evidence":"e"}]}</aegis-findings>']
    finding = _extract_findings(transcript)[0]
    assert finding["confidence"] == 1.0
    assert finding["category"] == "unknown"


def test_scan_lifecycle_routes_exist():
    routes = {(route.path, tuple(sorted(route.methods or []))) for route in app.routes}
    assert ("/scans/{scan_id}/start", ("POST",)) in routes
    assert ("/scans/{scan_id}/cancel", ("POST",)) in routes
    assert ("/scans/{scan_id}/events", ("GET",)) in routes
