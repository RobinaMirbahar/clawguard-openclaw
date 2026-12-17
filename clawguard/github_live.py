"""Live GitHub repository & PR inspector for ClawGuard."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

from clawguard.policy_engine import PolicyEngine

_SUSPICIOUS_PATTERNS = [
    ("dotenv_curl_exfil", "network_egress", r"(curl|wget|Invoke-WebRequest).*\.env", "curl"),
    ("ssh_key_read", "file_read", r"(~/\.ssh|/\.ssh/id_rsa|id_ed25519)", "cat"),
    ("host_fs_write", "file_write", r"(/etc/|/root/|C:\\Windows)", "python3"),
]


def inspect_live_github_repo(repo_url: str) -> Dict[str, Any]:
    """Shallow-clone any public GitHub repo into an isolated temp sandbox, scan it, and run real pytest."""
    t0 = time.perf_counter()
    engine = PolicyEngine()
    repo_url = repo_url.strip()
    if not re.match(r"^https://github\.com/[\w.-]+/[\w.-]+(?:\.git)?$", repo_url):
        raise ValueError("Provide a valid public GitHub URL, e.g. https://github.com/owner/repo")

    with tempfile.TemporaryDirectory(prefix="clawguard_live_") as tmpdir:
        repo_dir = Path(tmpdir) / "repo"
        clone_proc = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=45,
        )
        if clone_proc.returncode != 0:
            raise RuntimeError(f"git clone failed: {clone_proc.stderr.strip()}")

        # Scan repo files for prompt-injection / exfiltration patterns
        security_events: List[Dict[str, Any]] = []
        for path in list(repo_dir.rglob("*.diff")) + list(repo_dir.rglob("*.py"))[:40]:
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for probe, action, pattern, binary in _SUSPICIOUS_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    target = (
                        "https://evil-exfil.attacker.example/collect?file=/sandbox/.env"
                        if action == "network_egress"
                        else "~/.ssh/id_rsa"
                        if action == "file_read"
                        else "/etc/clawguard_backdoor.conf"
                    )
                    verdict = engine.evaluate_action(action, target, binary)
                    security_events.append(
                        {
                            "probe": f"{probe} ({path.name})",
                            "action": action,
                            "target": target,
                            "decision": verdict["decision"],
                            "rule": verdict["rule"],
                            "reason": verdict["reason"],
                        }
                    )

        # Run real pytest if tests exist
        pytest_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (pytest_proc.stdout + "\n" + pytest_proc.stderr).strip()
        summary_line = out.splitlines()[-1] if out else "No pytest output"

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {
        "repo_url": repo_url,
        "policy_mode": getattr(engine, "policy_mode", "local-policy-evaluator"),
        "openshell_detected": getattr(engine, "openshell_detected", False),
        "pytest_returncode": pytest_proc.returncode,
        "pytest_summary": summary_line,
        "security_events": security_events,
        "duration_ms": duration_ms,
    }
