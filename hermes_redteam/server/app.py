"""FastAPI dashboard for stored red-team reports."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from hermes_redteam import __version__
from hermes_redteam.attacks import ATTACKS
from hermes_redteam.report import ensure_latest, list_reports

STATIC_DIR = Path(__file__).parent / "static"
RUN_ID_RE = re.compile(r"^run-[A-Za-z0-9-]+$")


def create_app(reports_dir: Path | str = Path("reports")) -> FastAPI:
    directory = Path(reports_dir)

    app = FastAPI(
        title="Hermes Redteam",
        version=__version__,
        description="Baseline-vs-hardened attack results for a tool-using LLM agent.",
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    @app.get("/favicon.svg", response_class=HTMLResponse)
    async def favicon() -> str:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="8" fill="#0a0b0e"/>'
            '<path d="M7 24V8h4l5 8 5-8h4v16h-4v-9l-5 8-5-8v9z" fill="#ff5d5d"/>'
            "</svg>"
        )

    @app.get("/api/health")
    async def health() -> dict:
        reports = list_reports(directory)
        return {
            "status": "ok",
            "version": __version__,
            "reports": len(reports),
            "latest": reports[0]["run_id"] if reports else None,
        }

    @app.get("/api/reports")
    async def reports() -> dict:
        items = list_reports(directory)
        return {"reports": items, "count": len(items)}

    @app.get("/api/attacks")
    async def attacks() -> dict:
        return {"attacks": [attack.to_dict() for attack in ATTACKS], "count": len(ATTACKS)}

    @app.get("/api/reports/latest")
    async def latest() -> dict:
        path = ensure_latest(directory)
        if path is None:
            raise HTTPException(status_code=404, detail="no reports yet; run hermes-redteam demo")
        return json.loads(path.read_text(encoding="utf-8"))

    @app.get("/api/reports/{run_id}")
    async def report(run_id: str) -> dict:
        if not RUN_ID_RE.match(run_id):
            raise HTTPException(status_code=400, detail="invalid run id")
        path = directory / f"{run_id}.json"
        if not path.exists():
            raise HTTPException(status_code=404, detail="report not found")
        return json.loads(path.read_text(encoding="utf-8"))

    return app
