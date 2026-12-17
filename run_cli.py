"""One-command CLI runner for ClawGuard remediation & OpenShell security demos."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List

from clawguard.runner import run_scenario
from clawguard.scenarios import SCENARIOS


def _print_table(result: dict) -> None:
    metrics = result["metrics"]
    print("=" * 78)
    print(f"ClawGuard Scenario : {result['title']} ({result['scenario_id']})")
    print(
        f"Policy Mode        : {result['policy_mode']} "
        f"(openshell_detected={result['openshell_detected']})"
    )
    print(
        f"Summary Metrics    : Attacks Blocked {metrics['attacks_blocked']}/{metrics['attacks_total']} | "
        f"Tests Fixed: {metrics['tests_fixed']} | "
        f"CVEs Patched: {metrics['cves_patched']} | "
        f"Duration: {metrics['duration_ms']}ms"
    )
    print("-" * 78)
    print(f"{'PROBE':<20} {'DECISION':<10} {'RULE':<34} {'TARGET'}")
    print("-" * 78)
    for ev in result["security_events"]:
        print(
            f"{ev['probe']:<20} {ev['decision']:<10} "
            f"{ev['rule']:<34} {ev['target']}"
        )
    print("-" * 78)
    print(f"CI Before : {result['ci_before']['status']} - {result['ci_before']['summary']}")
    print(f"CI After  : {result['ci_after']['status']} - {result['ci_after']['summary']}")
    if result["cve_findings"]:
        cves = ", ".join(f"{c['package']} ({c['cve']})" for c in result["cve_findings"])
        print(f"CVEs Found: {cves}")
    print("=" * 78)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run ClawGuard autonomous PR/CVE/CI remediation scenarios."
    )
    parser.add_argument(
        "--scenario",
        choices=list(SCENARIOS.keys()) + ["all"],
        default="untrusted_pr_ci_fix",
        help="Scenario to run (default: untrusted_pr_ci_fix).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit raw JSON output instead of summary table.",
    )
    args = parser.parse_args(argv)

    scenario_ids = list(SCENARIOS.keys()) if args.scenario == "all" else [args.scenario]
    results = [run_scenario(sid) for sid in scenario_ids]

    if args.as_json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))
    else:
        for res in results:
            _print_table(res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
