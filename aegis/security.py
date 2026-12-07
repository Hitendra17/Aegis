import hashlib
import hmac
import secrets


def verify_oidc_token(token: str, issuer: str, audience: str, jwks_url: str) -> str:
    """Verify a signed OIDC JWT and return its tenant identity claim."""
    import jwt
    from jwt import PyJWKClient
    signing_key = PyJWKClient(jwks_url).get_signing_key_from_jwt(token).key
    claims = jwt.decode(token, signing_key, algorithms=["RS256", "ES256"], audience=audience, issuer=issuer)
    subject = claims.get("tenant_id") or claims.get("org_id") or claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise ValueError("OIDC token has no tenant identity claim")
    return subject


def hash_api_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_api_key(value: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(value), expected_hash)


def generate_api_key() -> str:
    return secrets.token_urlsafe(32)
