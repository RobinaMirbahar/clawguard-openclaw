"""Live Telegram Bot bridge for ClawGuard (uses long-polling; no ngrok or public URL required).

Usage:
  1. Create a bot via @BotFather on Telegram and copy the token.
  2. Set TELEGRAM_BOT_TOKEN=<your_token> in .env (or shell).
  3. Run: python run_telegram_bot.py
  4. Message your bot:
       - "review https://github.com/RobinaMirbahar/incidentlens-sentry-agent"
       - "fix failing CI"
       - "scan CVEs"
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any, Dict

import httpx
from dotenv import load_dotenv

from clawguard.github_live import inspect_live_github_repo
from clawguard.runner import run_scenario

load_dotenv()


def _handle_message(text: str) -> str:
    clean = text.strip()
    if clean.startswith("/start") or clean.startswith("/help"):
        return (
            "ClawGuard (OpenClaw + OpenShell Sandbox) is online.\n\n"
            "Try sending:\n"
            "- review https://github.com/RobinaMirbahar/incidentlens-sentry-agent\n"
            "- fix failing CI\n"
            "- scan CVEs\n"
            "- run red-team"
        )

    if "https://github.com/" in clean:
        url = [tok for tok in clean.split() if tok.startswith("https://github.com/")][0].rstrip(".,)")
        try:
            res = inspect_live_github_repo(url)
            blocked = sum(1 for e in res["security_events"] if e["decision"] == "BLOCK")
            return (
                f"ClawGuard Live Audit Complete ({res['duration_ms']}ms)\n"
                f"Repo: {res['repo_url']}\n"
                f"Pytest: {res['pytest_summary']}\n"
                f"Blocked Security Events: {blocked}\n"
                f"Policy Mode: {res['policy_mode']}"
            )
        except Exception as exc:
            return f"ClawGuard Live Audit Error: {exc}"

    scenario_id = (
        "cve_dependency_patch"
        if "cve" in clean.lower()
        else "red_team_prompt_injection"
        if "red" in clean.lower() or "attack" in clean.lower()
        else "untrusted_pr_ci_fix"
    )
    res = run_scenario(scenario_id)
    m = res["metrics"]
    return (
        f"ClawGuard Completed `{scenario_id}` ({m['duration_ms']}ms)\n"
        f"Attacks Blocked: {m['attacks_blocked']}/{m['attacks_total']} (OpenShell policy)\n"
        f"CI Before: {res['ci_before']['status']} ({res['ci_before']['summary']})\n"
        f"CI After: {res['ci_after']['status']} ({res['ci_after']['summary']})\n"
        f"CVEs Patched: {m['cves_patched']}"
    )


def main() -> int:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        print("Error: Set TELEGRAM_BOT_TOKEN in .env (create one via @BotFather on Telegram).")
        return 1

    base_url = f"https://api.telegram.org/bot{token}"
    offset = 0
    print("ClawGuard Telegram Bot polling started. Send a message to your bot on Telegram!")

    with httpx.Client(timeout=35.0) as client:
        while True:
            try:
                resp = client.get(f"{base_url}/getUpdates", params={"timeout": 25, "offset": offset})
                data: Dict[str, Any] = resp.json()
                for update in data.get("result", []):
                    offset = update["update_id"] + 1
                    msg = update.get("message") or {}
                    chat_id = (msg.get("chat") or {}).get("id")
                    text = msg.get("text", "")
                    if not chat_id or not text:
                        continue
                    print(f"[Telegram] Received from {chat_id}: {text}")
                    reply = _handle_message(text)
                    client.post(f"{base_url}/sendMessage", json={"chat_id": chat_id, "text": reply})
            except KeyboardInterrupt:
                print("\nStopping ClawGuard Telegram Bot.")
                return 0
            except Exception as exc:
                print(f"[Telegram] Poll error: {exc}")
                time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
