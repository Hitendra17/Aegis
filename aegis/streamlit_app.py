import json
import os
import httpx
import streamlit as st

API = os.getenv("API_URL", "http://localhost:8000")
HEADERS = {"X-API-Key": os.getenv("API_KEY", ""), "X-Owner-ID": os.getenv("OWNER_ID", "local")}
st.set_page_config(page_title="Aegis | HoneyBees", page_icon="🐝", layout="wide")
st.title("🐝 Aegis")
st.caption("Authorization-first web assessment for local labs")

with st.sidebar:
    st.subheader("Register local target")
    name = st.text_input("Target name", "Aegis Demo Lab")
    url = st.text_input("Lab URL", "http://lab:8001")
    confirmed = st.checkbox("I own this target or have explicit authorization to test it")
    if st.button("Register target", type="primary"):
        try:
            response = httpx.post(f"{API}/targets", headers=HEADERS, json={"name": name, "base_url": url, "authorization_confirmed": confirmed}, timeout=10)
            response.raise_for_status()
            st.success(f"Registered target #{response.json()['id']}")
        except Exception as exc:
            st.error(str(exc))

try:
    targets = httpx.get(f"{API}/targets", headers=HEADERS, timeout=5).json()
    scans = httpx.get(f"{API}/scans", headers=HEADERS, timeout=5).json()
except Exception as exc:
    st.error(f"API unavailable: {exc}")
    st.stop()

left, right = st.columns([1, 2])
with left:
    st.subheader("Authorized targets")
    if targets:
        choice = st.selectbox("Choose target", targets, format_func=lambda t: f"#{t['id']} · {t['name']} ({t['base_url']})")
        if st.button("Start safe assessment", type="primary"):
            created = httpx.post(f"{API}/scans", headers=HEADERS, params={"target_id": choice["id"]}, timeout=10)
            created.raise_for_status()
            scan_id = created.json()["id"]
            started = httpx.post(f"{API}/scans/{scan_id}/start", headers=HEADERS, timeout=10)
            started.raise_for_status()
            status = st.empty()
            events = st.empty()
            rows = []
            with httpx.stream("GET", f"{API}/scans/{scan_id}/events", headers=HEADERS, timeout=None) as response:
                response.raise_for_status()
                current = None
                for line in response.iter_lines():
                    if line.startswith("event: "):
                        current = line[7:]
                    elif line.startswith("data: "):
                        try:
                            rows.append({"event": current, **json.loads(line[6:])})
                        except Exception:
                            rows.append({"event": current, "data": line[6:]})
                        status.info(f"Latest: {current}")
                        events.json(rows)
with right:
    st.subheader("Recent scans")
    st.dataframe(scans, use_container_width=True, hide_index=True)
    if scans:
        selected = st.selectbox("View scan", scans, format_func=lambda s: f"{s['created_at']} · {s['status']} · {s['id'][:8]}")
        detail = httpx.get(f"{API}/scans/{selected['id']}", headers=HEADERS, timeout=5).json()
        st.json(detail)
