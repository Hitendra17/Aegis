from urllib.parse import urljoin, urlparse
import httpx

MAX_BODY = 1_000_000


async def discover(base_url: str) -> dict:
    """Perform bounded, read-only discovery against a pre-authorized lab target."""
    async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
        response = await client.get(base_url, headers={"User-Agent": "Aegis-Lab/0.1"})
    text = response.text[:MAX_BODY]
    links: set[str] = set()
    import re
    for path in re.findall(r'''(?:href|action)=["']([^"'#]+)["']''', text, flags=re.I):
        absolute = urljoin(base_url + "/", path)
        parsed = urlparse(absolute)
        if parsed.netloc == urlparse(base_url).netloc and parsed.scheme == "http":
            links.add(absolute)
    headers = {k.lower(): v for k, v in response.headers.items() if k.lower() in {"server", "content-type", "x-powered-by"}}
    return {"status_code": response.status_code, "headers": headers, "links": sorted(links)[:100], "bytes_read": len(response.content), "title": (re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S).group(1).strip() if re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S) else None)}
