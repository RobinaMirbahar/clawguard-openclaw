#!/usr/bin/env python3
"""Validate NVIDIA OpenShell v1 policy schema for ClawGuard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[3] / "policies" / "clawguard-strict.yaml"


def verify_policy(policy_path: Path | str = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    """Validate an NVIDIA OpenShell v1 policy YAML file.

    Returns a dict with ``valid`` (bool), ``errors`` (list[str]), and ``summary`` (dict).
    """
    path = Path(policy_path)
    errors: list[str] = []

    if not path.exists():
        return {"valid": False, "errors": [f"Policy file not found: {path}"], "summary": {}}

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return {"valid": False, "errors": [f"YAML parse error: {exc}"], "summary": {}}

    if not isinstance(data, dict):
        return {"valid": False, "errors": ["Policy root must be a YAML mapping."], "summary": {}}

    if data.get("version") != 1:
        errors.append(f"Expected version: 1, got {data.get('version')!r}.")

    # filesystem_policy
    fs = data.get("filesystem_policy")
    if not isinstance(fs, dict):
        errors.append("Missing or invalid 'filesystem_policy' mapping.")
    else:
        rw = fs.get("read_write")
        ro = fs.get("read_only")
        if not isinstance(ro, list) or not ro:
            errors.append("'filesystem_policy.read_only' must be a non-empty list.")
        if not isinstance(rw, list) or "/sandbox" not in rw:
            errors.append("'filesystem_policy.read_write' must include '/sandbox'.")
        if isinstance(rw, list):
            for forbidden in ("/", "/etc", "/root", "~/.ssh"):
                if forbidden in rw:
                    errors.append(f"Unsafe path {forbidden!r} in filesystem_policy.read_write.")

    # landlock
    landlock = data.get("landlock")
    if not isinstance(landlock, dict) or landlock.get("compatibility") != "best_effort":
        errors.append("'landlock.compatibility' must be set to 'best_effort'.")

    # process
    proc = data.get("process")
    if not isinstance(proc, dict):
        errors.append("Missing or invalid 'process' mapping.")
    else:
        user = proc.get("run_as_user")
        group = proc.get("run_as_group")
        if not user or user == "root":
            errors.append("'process.run_as_user' must be a non-root user.")
        if not group or group == "root":
            errors.append("'process.run_as_group' must be a non-root group.")

    # network_policies
    net = data.get("network_policies")
    endpoint_count = 0
    if not isinstance(net, dict) or not net:
        errors.append("Missing or empty 'network_policies' mapping.")
    else:
        for policy_name, cfg in net.items():
            if not isinstance(cfg, dict):
                errors.append(f"network_policies.{policy_name} must be a mapping.")
                continue
            endpoints = cfg.get("endpoints")
            binaries = cfg.get("binaries")
            if not isinstance(endpoints, list) or not endpoints:
                errors.append(f"network_policies.{policy_name}.endpoints must be a non-empty list.")
            else:
                for idx, ep in enumerate(endpoints):
                    endpoint_count += 1
                    if not isinstance(ep, dict):
                        errors.append(f"network_policies.{policy_name}.endpoints[{idx}] must be a mapping.")
                        continue
                    for req_key in ("host", "port", "protocol", "tls", "enforcement"):
                        if req_key not in ep:
                            errors.append(
                                f"network_policies.{policy_name}.endpoints[{idx}] missing '{req_key}'."
                            )
                    if ep.get("protocol") != "rest":
                        errors.append(
                            f"network_policies.{policy_name}.endpoints[{idx}].protocol must be 'rest'."
                        )
                    if ep.get("tls") != "terminate":
                        errors.append(
                            f"network_policies.{policy_name}.endpoints[{idx}].tls must be 'terminate'."
                        )
                    if ep.get("enforcement") != "enforce":
                        errors.append(
                            f"network_policies.{policy_name}.endpoints[{idx}].enforcement must be 'enforce'."
                        )
            if not isinstance(binaries, list) or not binaries:
                errors.append(f"network_policies.{policy_name}.binaries must be a non-empty list.")
            else:
                for b in binaries:
                    bpath = b.get("path", "") if isinstance(b, dict) else ""
                    if bpath.endswith("/curl") or bpath == "curl":
                        errors.append(
                            f"network_policies.{policy_name}.binaries must not allowlist 'curl'."
                        )

    # network_middlewares
    middlewares = data.get("network_middlewares")
    if not isinstance(middlewares, list) or not middlewares:
        errors.append("Missing or empty 'network_middlewares' list.")

    summary = {
        "policy_path": str(path),
        "version": data.get("version"),
        "network_policy_count": len(net) if isinstance(net, dict) else 0,
        "endpoint_count": endpoint_count,
        "middleware_count": len(middlewares) if isinstance(middlewares, list) else 0,
    }
    return {"valid": len(errors) == 0, "errors": errors, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify ClawGuard NVIDIA OpenShell v1 policy YAML.")
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY_PATH,
        help="Path to OpenShell v1 policy YAML.",
    )
    parser.add_argument("--json", action="store_true", help="Output result as JSON.")
    args = parser.parse_args(argv)

    result = verify_policy(args.policy)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result["valid"]:
            s = result["summary"]
            print(
                f"[OK] OpenShell v{s['version']} policy valid: {s['policy_path']} "
                f"({s['network_policy_count']} network policies, {s['endpoint_count']} endpoints, "
                f"{s['middleware_count']} middlewares)"
            )
        else:
            print(f"[FAIL] Policy validation failed for {args.policy}:", file=sys.stderr)
            for err in result["errors"]:
                print(f"  - {err}", file=sys.stderr)

    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
