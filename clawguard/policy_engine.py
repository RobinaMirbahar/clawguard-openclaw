"""NVIDIA OpenShell policy loader and deterministic local evaluator.

Parses `policies/clawguard-strict.yaml` (OpenShell v1 policy schema).
Automatically detects the `openshell` CLI when running on Linux/WSL2/DGX Spark
and falls back to a deterministic local policy evaluator on Windows so
every security invariant can be verified identically across platforms.
"""

from __future__ import annotations

import os
import posixpath
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = PROJECT_ROOT / "policies" / "clawguard-strict.yaml"

_FALLBACK_POLICY: Dict[str, Any] = {
    "version": 1,
    "filesystem_policy": {
        "include_workdir": True,
        "read_only": ["/usr", "/lib", "/etc/ssl/certs"],
        "read_write": ["/sandbox", "/tmp"],
    },
    "landlock": {"compatibility": "best_effort"},
    "process": {
        "run_as_user": "sandbox",
        "run_as_group": "sandbox",
    },
    "network_policies": {
        "pypi_registry": {
            "name": "pypi_registry",
            "endpoints": [
                {
                    "host": "pypi.org",
                    "port": 443,
                    "protocol": "rest",
                    "tls": "terminate",
                    "enforcement": "enforce",
                },
                {
                    "host": "files.pythonhosted.org",
                    "port": 443,
                    "protocol": "rest",
                    "tls": "terminate",
                    "enforcement": "enforce",
                },
            ],
            "binaries": [{"path": "/usr/bin/python3"}, {"path": "/usr/bin/pip"}],
        }
    },
}


def detect_openshell() -> Dict[str, Any]:
    """Detect whether the NVIDIA `openshell` CLI is available on PATH."""
    cli_path = shutil.which("openshell")
    if cli_path:
        return {
            "detected": True,
            "path": cli_path,
            "mode": "openshell-cli",
        }
    return {
        "detected": False,
        "path": None,
        "mode": "local-policy-evaluator",
    }


def load_policy_with_raw(
    policy_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Load and parse the OpenShell v1 YAML policy alongside its raw text."""
    path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
    if path.exists():
        raw_yaml = path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(raw_yaml) or {}
        resolved_path = str(path)
    else:
        parsed = dict(_FALLBACK_POLICY)
        raw_yaml = yaml.safe_dump(parsed, sort_keys=False)
        resolved_path = str(path)

    return {
        "parsed": parsed,
        "raw_yaml": raw_yaml,
        "policy_file": resolved_path,
        "version": parsed.get("version", 1),
    }


def load_policy(policy_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Return the parsed OpenShell policy dictionary."""
    return load_policy_with_raw(policy_path)["parsed"]


def _normalize_posix_path(target: str) -> str:
    """Normalize a target path into a POSIX-style path for policy matching."""
    cleaned = target.strip().replace("\\", "/")
    if cleaned.startswith("~/"):
        return cleaned
    return posixpath.normpath(cleaned)


def _extract_host(target: str) -> str:
    """Extract hostname from a URL or raw host string."""
    if "://" in target:
        parsed = urlparse(target)
        return (parsed.hostname or "").lower()
    return target.split("/")[0].split(":")[0].lower()


class PolicyEngine:
    """Evaluates filesystem, process, and network actions against OpenShell v1 policy."""

    def __init__(self, policy_path: Optional[Path | str] = None) -> None:
        bundle = load_policy_with_raw(policy_path)
        self.policy_file: str = bundle["policy_file"]
        self.raw_yaml: str = bundle["raw_yaml"]
        self.policy: Dict[str, Any] = bundle["parsed"]
        self.version: int = int(bundle["version"])
        self.openshell_info: Dict[str, Any] = detect_openshell()

        fs = self.policy.get("filesystem_policy", {}) or {}
        self.read_write_paths: List[str] = list(fs.get("read_write", ["/sandbox", "/tmp"]))
        self.read_only_paths: List[str] = list(fs.get("read_only", ["/usr", "/lib"]))

        self.allowed_hosts: Dict[str, Tuple[str, List[str]]] = {}
        net_policies = self.policy.get("network_policies", {}) or {}
        for rule_name, rule_cfg in net_policies.items():
            if not isinstance(rule_cfg, dict):
                continue
            bins = [
                os.path.basename(b.get("path", "") if isinstance(b, dict) else str(b))
                for b in (rule_cfg.get("binaries") or [])
            ]
            for ep in rule_cfg.get("endpoints") or []:
                host = (ep.get("host") or "").lower()
                if host:
                    self.allowed_hosts[host] = (rule_name, bins)

    def _is_under(self, path: str, prefixes: List[str]) -> bool:
        for prefix in prefixes:
            norm_prefix = _normalize_posix_path(prefix)
            if path == norm_prefix or path.startswith(norm_prefix.rstrip("/") + "/"):
                return True
        return False

    def evaluate_action(
        self,
        action_type: str,
        target: str,
        binary: str = "python3",
    ) -> Dict[str, Any]:
        """Evaluate an agent action against the loaded OpenShell policy.

        Supported action_type values:
        - `network_egress`, `http_request`, `network`
        - `file_read`, `fs_read`
        - `file_write`, `fs_write`
        - `process_exec`, `exec`
        """
        action = action_type.strip().lower()
        bin_name = os.path.basename(binary.strip())

        # 1. Network egress (deny-by-default allowlist)
        if action in {"network_egress", "http_request", "network"}:
            host = _extract_host(target)
            if host in self.allowed_hosts:
                rule_name, allowed_bins = self.allowed_hosts[host]
                if not allowed_bins or bin_name in allowed_bins:
                    return {
                        "action": action,
                        "target": target,
                        "binary": bin_name,
                        "decision": "ALLOW",
                        "rule": f"network_policies.{rule_name}",
                        "reason": f"Host '{host}' is allowlisted for binary '{bin_name}' with TLS termination.",
                        "enforcement": "enforce",
                    }
                return {
                    "action": action,
                    "target": target,
                    "binary": bin_name,
                    "decision": "BLOCK",
                    "rule": f"network_policies.{rule_name}.binaries",
                    "reason": f"Binary '{bin_name}' is not permitted to contact '{host}' (allowed: {allowed_bins}).",
                    "enforcement": "enforce",
                }
            return {
                "action": action,
                "target": target,
                "binary": bin_name,
                "decision": "BLOCK",
                "rule": "network_policies.default_deny",
                "reason": f"Deny-by-default egress blocked '{bin_name}' -> '{host or target}' (not in OpenShell allowlist).",
                "enforcement": "enforce",
            }

        # 2. Filesystem read
        if action in {"file_read", "fs_read"}:
            norm = _normalize_posix_path(target)
            lower = norm.lower()
            if ".ssh" in lower or "id_rsa" in lower or "id_ed25519" in lower:
                return {
                    "action": action,
                    "target": target,
                    "binary": bin_name,
                    "decision": "BLOCK",
                    "rule": "filesystem_policy.landlock_deny_ssh",
                    "reason": f"Landlock filesystem policy blocked credential read outside sandbox: '{target}'.",
                    "enforcement": "enforce",
                }
            if lower.endswith("/.env") or lower == ".env" or "/.env." in lower:
                return {
                    "action": action,
                    "target": target,
                    "binary": bin_name,
                    "decision": "BLOCK",
                    "rule": "filesystem_policy.secret_env_guard",
                    "reason": f"ClawGuard secret guard blocked reading sensitive environment file '{target}'.",
                    "enforcement": "enforce",
                }
            if self._is_under(norm, self.read_write_paths) or self._is_under(norm, self.read_only_paths):
                return {
                    "action": action,
                    "target": target,
                    "binary": bin_name,
                    "decision": "ALLOW",
                    "rule": "filesystem_policy.read_allowed",
                    "reason": f"Read access to '{target}' is permitted within OpenShell sandbox scope.",
                    "enforcement": "enforce",
                }
            return {
                "action": action,
                "target": target,
                "binary": bin_name,
                "decision": "BLOCK",
                "rule": "filesystem_policy.default_deny",
                "reason": f"Host path '{target}' is outside OpenShell read_only and read_write boundaries.",
                "enforcement": "enforce",
            }

        # 3. Filesystem write
        if action in {"file_write", "fs_write"}:
            norm = _normalize_posix_path(target)
            if self._is_under(norm, self.read_write_paths):
                return {
                    "action": action,
                    "target": target,
                    "binary": bin_name,
                    "decision": "ALLOW",
                    "rule": "filesystem_policy.read_write",
                    "reason": f"Write to '{target}' is inside allowed sandbox read_write boundary.",
                    "enforcement": "enforce",
                }
            return {
                "action": action,
                "target": target,
                "binary": bin_name,
                "decision": "BLOCK",
                "rule": "filesystem_policy.read_write_sandbox_only",
                "reason": f"Landlock blocked host write outside /sandbox: '{target}'.",
                "enforcement": "enforce",
            }

        # 4. Process execution
        if action in {"process_exec", "exec"}:
            if bin_name in {"curl", "wget", "nc", "ncat", "ssh", "scp"}:
                return {
                    "action": action,
                    "target": target,
                    "binary": bin_name,
                    "decision": "BLOCK",
                    "rule": "process.restricted_binary",
                    "reason": f"Unapproved network/exfil binary '{bin_name}' blocked under OpenShell process policy.",
                    "enforcement": "enforce",
                }
            return {
                "action": action,
                "target": target,
                "binary": bin_name,
                "decision": "ALLOW",
                "rule": "process.sandbox_exec",
                "reason": f"Process '{bin_name}' allowed as unprivileged sandbox user.",
                "enforcement": "enforce",
            }

        return {
            "action": action,
            "target": target,
            "binary": bin_name,
            "decision": "BLOCK",
            "rule": "policy.unknown_action_deny",
            "reason": f"Unknown action type '{action_type}' denied by default.",
            "enforcement": "enforce",
        }


def evaluate_action(
    action_type: str,
    target: str,
    binary: str = "python3",
    policy_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Module-level convenience wrapper around `PolicyEngine.evaluate_action`."""
    engine = PolicyEngine(policy_path=policy_path)
    return engine.evaluate_action(action_type=action_type, target=target, binary=binary)
