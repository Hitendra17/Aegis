import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

MAX_BODY = 1_000_000
MAX_LINKS = 100
MAX_FORMS = 100
MAX_INPUTS = 250


class FormEvidence(BaseModel):
    action: str
    method: str = "GET"
    inputs: list[str] = Field(default_factory=list)


class DiscoveryEvidence(BaseModel):
    status_code: int
    headers: dict[str, str]
    links: list[str]
    forms: list[FormEvidence]
    inputs: list[str]
    scripts: list[str]
    technologies: list[str]
    api_hints: list[str]
    cookies: list[str]
    body_preview: str
    bytes_read: int
    truncated: bool
    title: str | None = None


def _same_origin(url: str, base_url: str) -> bool:
    candidate, origin = urlparse(url), urlparse(base_url)
    return candidate.scheme == origin.scheme and candidate.netloc == origin.netloc


def _absolute(value: str, base_url: str) -> str:
    return urljoin(base_url + "/", value.strip())


def _extract_html(text: str, base_url: str) -> dict[str, Any]:
    links: set[str] = set()
    for raw in re.findall(r'''(?:href|action)=['"]([^'"#]+)['"]''', text, flags=re.I):
        absolute = _absolute(raw, base_url)
        if _same_origin(absolute, base_url):
            links.add(absolute)

    scripts = sorted({_absolute(raw, base_url) for raw in re.findall(
        r'''<script[^>]+src=['"]([^'"]+)['"]''', text, flags=re.I)
        if _same_origin(_absolute(raw, base_url), base_url)})[:MAX_LINKS]

    forms: list[FormEvidence] = []
    for match in re.finditer(r"<form\b([^>]*)>(.*?)</form>", text, flags=re.I | re.S):
        if len(forms) >= MAX_FORMS:
            break
        attributes, body = match.groups()
        action_match = re.search(r'''\baction=['"]([^'"]*)['"]''', attributes, flags=re.I)
        method_match = re.search(r'''\bmethod=['"]([^'"]*)['"]''', attributes, flags=re.I)
        action = _absolute(action_match.group(1) if action_match else base_url, base_url)
        if not _same_origin(action, base_url):
            continue
        names = sorted(set(re.findall(r'''\b(?:name|id)=['"]([^'"]+)['"]''', body, flags=re.I)))
        forms.append(FormEvidence(action=action, method=(method_match.group(1) if method_match else "GET").upper(), inputs=names))

    inputs = sorted(set(re.findall(r'''<(?:input|textarea|select)\b[^>]*(?:name|id)=['"]([^'"]+)['"]''', text, flags=re.I)))[:MAX_INPUTS]
    api_hints = sorted({url for url in links if any(marker in url.lower() for marker in ("/api/", "/graphql", "/swagger", "/openapi"))})
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.I | re.S)
    return {
        "links": sorted(links)[:MAX_LINKS], "forms": forms, "inputs": inputs,
        "scripts": scripts, "api_hints": api_hints,
        "title": re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else None,
    }


async def discover(base_url: str) -> dict:
    """Perform bounded, read-only discovery against a pre-authorized lab target."""
    async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
        async with client.stream("GET", base_url, headers={"User-Agent": "Aegis-Lab/0.1"}) as response:
            chunks: list[bytes] = []
            bytes_read = 0
            truncated = False
            async for chunk in response.aiter_bytes():
                remaining = MAX_BODY - bytes_read
                if remaining <= 0:
                    truncated = True
                    break
                chunks.append(chunk[:remaining])
                bytes_read += min(len(chunk), remaining)
                if len(chunk) > remaining:
                    truncated = True
                    break
            body = b"".join(chunks)
            headers = {k.lower(): v for k, v in response.headers.items()
                       if k.lower() in {"server", "content-type", "x-powered-by", "content-security-policy",
                                       "strict-transport-security", "x-frame-options", "x-content-type-options",
                                       "set-cookie"}}
            content_type = response.headers.get("content-type", "")
            text = body.decode(response.encoding or "utf-8", errors="replace") if "text" in content_type or "html" in content_type or not content_type else ""
            evidence = _extract_html(text, base_url) if text else {"links": [], "forms": [], "inputs": [], "scripts": [], "api_hints": [], "title": None}
            technologies = []
            if response.headers.get("server"):
                technologies.append(f"server:{response.headers['server']}")
            if response.headers.get("x-powered-by"):
                technologies.append(f"x-powered-by:{response.headers['x-powered-by']}")
            return DiscoveryEvidence(
                status_code=response.status_code, headers=headers, technologies=technologies,
                cookies=[value for key, value in response.headers.multi_items() if key.lower() == "set-cookie"],
                body_preview=text[:10_000], bytes_read=bytes_read, truncated=truncated, **evidence,
            ).model_dump(mode="json")
