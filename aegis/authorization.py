from urllib.parse import urlparse

ALLOWED_LAB_HOSTS = {"localhost", "127.0.0.1", "::1", "lab"}


def validate_local_lab_url(value: str) -> str:
    """Only permit explicitly registered loopback or compose lab endpoints."""
    parsed = urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in ALLOWED_LAB_HOSTS:
        raise ValueError("Only HTTP targets on localhost or the bundled 'lab' service are allowed")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Credentials, query strings, and fragments are not accepted in target URLs")
    if parsed.port not in (None, 80, 8001):
        raise ValueError("Target port is outside the local lab allowlist")
    return value.rstrip("/")
