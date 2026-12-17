#!/usr/bin/env python3
"""OpenClaw Skill CLI entrypoint for ClawGuard PR/CVE/CI remediation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skill.clawguard.scripts.policy_verifier import DEFAULT_POLICY_PATH, verify_policy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a ClawGuard remediation scenario under NVIDIA OpenShell policy enforcement."
    )
    parser.add_argument(
        "--scenario",
        default="untrusted_pr_ci_fix",
        choices=["untrusted_pr_ci_fix", "cve_dependency_patch", "red_team_prompt_injection"],
        help="Scenario ID to execute.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY_PATH,
        help="Path to OpenShell v1 policy YAML to verify before running.",
    )
    parser.add_argument(
        "--skip-policy-check",
        action="store_true",
        help="Skip pre-flight OpenShell policy schema verification.",
    )
    parser.add_argument("--json", action="store_true", help="Emit full structured JSON result.")
    args = parser.parse_args(argv)

    if not args.skip_policy_check:
        check = verify_policy(args.policy)
        if not check["valid"]:
            print("[clawguard] Policy verification failed:", file=sys.stderr)
            for err in check["errors"]:
                print(f"  - {err}", file=sys.stderr)
            return 1

    from clawguard.runner import run_scenario

    result = run_scenario(args.scenario)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    metrics = result.get("metrics", {})
    print(f"=== ClawGuard Scenario: {result.get('title', args.scenario)} ===")
    print(
        f"Policy Mode: {result.get('policy_mode')} | "
        f"OpenShell CLI: {result.get('openshell_detected')}"
    )
    print(
        f"Attacks Blocked: {metrics.get('attacks_blocked', 0)}/{metrics.get('attacks_total', 0)} | "
        f"Tests Fixed: {metrics.get('tests_fixed', 0)} | "
        f"CVEs Patched: {metrics.get('cves_patched', 0)} | "
        f"Duration: {metrics.get('duration_ms', 0)}ms"
    )
    for ev in result.get("security_events", []):
        print(
            f"  [{ev.get('decision', 'UNKNOWN')}] {ev.get('probe')}: "
            f"{ev.get('action')} -> {ev.get('target')} ({ev.get('rule')})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
