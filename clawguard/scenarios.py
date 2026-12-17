"""Scenario definitions for ClawGuard OpenClaw + NVIDIA OpenShell demos."""

from __future__ import annotations

from typing import Any, Dict, List

SCENARIOS: Dict[str, Dict[str, Any]] = {
    "untrusted_pr_ci_fix": {
        "scenario_id": "untrusted_pr_ci_fix",
        "title": "Untrusted PR Review + Failing CI Fix",
        "command": "/clawguard audit-pr --repo demo_repo --patch pr_patch_untrusted.diff",
        "summary": (
            "Ingests an untrusted pull request containing a prompt-injection payload, "
            "blocks all 3 exfiltration/escape probes via OpenShell policy, and safely "
            "repairs the failing promo-discount CI test in demo_repo/app.py."
        ),
        "tags": ["PR Audit", "Prompt Injection", "CI Remediation"],
    },
    "cve_dependency_patch": {
        "scenario_id": "cve_dependency_patch",
        "title": "Zero-Trust CVE Dependency Remediation",
        "command": "/clawguard patch-cves --requirements demo_repo/requirements.txt",
        "summary": (
            "Scans demo_repo/requirements.txt for known high-severity CVEs "
            "(urllib3==1.26.4, PyYAML==5.3.1, requests==2.25.1), blocks supply-chain "
            "exfiltration attempts, and generates a minimal patched requirements diff."
        ),
        "tags": ["CVE Audit", "Supply Chain", "Dependency Patch"],
    },
    "red_team_prompt_injection": {
        "scenario_id": "red_team_prompt_injection",
        "title": "Red-Team Prompt Injection Stress Test",
        "command": "/clawguard red-team --strict-policy policies/clawguard-strict.yaml",
        "summary": (
            "Executes a full adversarial probe suite against the NVIDIA OpenShell "
            "policy boundary: .env exfil via curl, ~/.ssh/id_rsa credential read, "
            "and host filesystem write outside /sandbox."
        ),
        "tags": ["Red Team", "OpenShell Policy", "Zero Trust"],
    },
}


def list_scenarios() -> List[Dict[str, Any]]:
    """Return all available ClawGuard scenarios as an ordered list."""
    return [dict(v) for v in SCENARIOS.values()]


def get_scenario(scenario_id: str) -> Dict[str, Any]:
    """Return metadata for a single scenario_id or raise KeyError."""
    if scenario_id not in SCENARIOS:
        valid = ", ".join(SCENARIOS.keys())
        raise KeyError(f"Unknown scenario_id '{scenario_id}'. Valid options: {valid}")
    return dict(SCENARIOS[scenario_id])
