from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.get("/", response_class=HTMLResponse)
def home():
    return """<!doctype html><html><head><title>Aegis Training Lab</title></head><body>
    <h1>Aegis Training Lab</h1><nav><a href='/about'>About</a> <a href='/api/status'>API status</a></nav>
    <form action='/search' method='get'><label>Search <input name='q'></label><button>Go</button></form>
    </body></html>"""


@app.get("/about", response_class=HTMLResponse)
def about():
    return "<html><title>About</title><body><h1>Local training application</h1></body></html>"


@app.get("/api/status")
def status():
    return {"status": "ok", "environment": "intentionally vulnerable training fixture is not enabled"}


@app.get("/search")
def search(q: str = ""):
    return {"query": q, "results": []}
