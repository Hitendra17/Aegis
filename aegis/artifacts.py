import json
from pathlib import Path
from aegis.config import settings


def persist_artifact(scan_id: str, payload: dict) -> str:
    root = Path(settings.artifact_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{scan_id}.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return str(path)
