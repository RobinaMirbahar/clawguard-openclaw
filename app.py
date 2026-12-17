"""ClawGuard Control Room — FastAPI backend."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from clawguard.policy_engine import detect_openshell, load_policy_with_raw
from clawguard.runner import run_scenario
from clawguard.scenarios import list_scenarios

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="ClawGuard Control Room",
    description="OpenClaw + NVIDIA OpenShell sandboxed PR, CI, and CVE remediation.",
    version="1.0.0",
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class RunScenarioRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1, description="Scenario identifier to execute")


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Control Room UI not found")
    return FileResponse(index_path)


@app.get("/api/health")
def api_health() -> dict[str, Any]:
    openshell_info = detect_openshell()
    policy_info = load_policy_with_raw()
    return {
        "status": "ok",
        "openshell_detected": openshell_info["detected"],
        "openshell_mode": openshell_info["mode"],
        "openshell_path": openshell_info["path"],
        "policy_file": policy_info["policy_file"],
        "policy_version": policy_info["version"],
    }


@app.get("/api/scenarios")
def api_scenarios() -> list[dict[str, Any]]:
    return list_scenarios()


@app.get("/api/policy")
def api_policy() -> dict[str, Any]:
    policy_info = load_policy_with_raw()
    return {
        "policy_file": policy_info["policy_file"],
        "version": policy_info["version"],
        "parsed": policy_info["parsed"],
        "raw_yaml": policy_info["raw_yaml"],
    }


@app.post("/api/run")
def api_run(payload: RunScenarioRequest) -> dict[str, Any]:
    try:
        return run_scenario(payload.scenario_id)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
