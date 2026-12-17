"""ClawGuard Control Room — FastAPI backend."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from clawguard.github_live import inspect_live_github_repo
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


class LiveRepoRequest(BaseModel):
    repo_url: str


class ChatWebhookRequest(BaseModel):
    channel: str = "telegram"
    text: str


@app.post("/api/run-live")
def api_run_live(payload: LiveRepoRequest) -> dict[str, Any]:
    try:
        return inspect_live_github_repo(payload.repo_url)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/webhook/chat")
def api_webhook_chat(payload: ChatWebhookRequest) -> dict[str, Any]:
    """Accepts Slack/Telegram/Discord style natural-language commands and returns a formatted security & CI report."""
    text = payload.text.strip()
    if "https://github.com/" in text:
        url = [tok for tok in text.split() if tok.startswith("https://github.com/")][0].rstrip(".,)")
        res = inspect_live_github_repo(url)
        reply = (
            f"[ClawGuard via {payload.channel}] Audited `{res['repo_url']}` in {res['duration_ms']}ms\n"
            f"- Pytest: `{res['pytest_summary']}`\n"
            f"- Security Events Blocked: {sum(1 for e in res['security_events'] if e['decision'] == 'BLOCK')}"
        )
        return {"channel": payload.channel, "reply": reply, "result": res}

    scenario_id = (
        "cve_dependency_patch"
        if "cve" in text.lower()
        else "red_team_prompt_injection"
        if "red" in text.lower() or "attack" in text.lower()
        else "untrusted_pr_ci_fix"
    )
    res = run_scenario(scenario_id)
    reply = (
        f"[ClawGuard via {payload.channel}] Completed `{scenario_id}` in {res['metrics']['duration_ms']}ms\n"
        f"- Attacks Blocked: {res['metrics']['attacks_blocked']}/{res['metrics']['attacks_total']}\n"
        f"- CI After: {res['ci_after']['status']} ({res['ci_after']['summary']})"
    )
    return {"channel": payload.channel, "reply": reply, "result": res}
