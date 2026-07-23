"""FastAPI observability API + dashboard host.

Endpoints:
  GET /              -> live dashboard (HTML)
  GET /api/stats     -> rolling platform metrics
  GET /api/flows     -> recent classified flows
  GET /api/alerts    -> recent security alerts
  GET /health        -> liveness

The Store is injected by the runner; this module just exposes it.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from .store import Store

_DASHBOARD = Path(__file__).resolve().parent / "dashboard.html"


def create_app(store: Store) -> FastAPI:
    app = FastAPI(title="AI-5G Observability & Cybersecurity Platform",
                  version="0.1.0")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/stats")
    def stats():
        return JSONResponse(store.snapshot())

    @app.get("/api/flows")
    def flows(limit: int = 50):
        return JSONResponse(store.recent_flows(limit))

    @app.get("/api/alerts")
    def alerts(limit: int = 50):
        return JSONResponse(store.recent_alerts(limit))

    @app.get("/", response_class=HTMLResponse)
    def dashboard():
        try:
            return _DASHBOARD.read_text()
        except FileNotFoundError:
            return HTMLResponse("<h1>dashboard.html missing</h1>", status_code=500)

    return app
