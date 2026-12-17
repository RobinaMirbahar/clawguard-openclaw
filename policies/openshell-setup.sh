#!/usr/bin/env bash
set -euo pipefail

# ClawGuard NVIDIA OpenShell Bootstrap Script (Linux / WSL2 / DGX Spark)
# Validates the strict OpenShell v1 policy and launches an isolated sandbox.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
POLICY_FILE="${POLICY_FILE:-${REPO_ROOT}/policies/clawguard-strict.yaml}"
SANDBOX_NAME="${SANDBOX_NAME:-clawguard-remediator}"
SANDBOX_WORKDIR="${SANDBOX_WORKDIR:-/sandbox}"
DRY_RUN="${DRY_RUN:-0}"

echo "[clawguard] Checking NVIDIA OpenShell CLI..."
if ! command -v openshell >/dev/null 2>&1; then
  echo "[clawguard] ERROR: 'openshell' CLI not found in PATH." >&2
  echo "[clawguard] Install NVIDIA OpenShell on Linux/WSL2/DGX Spark and retry." >&2
  exit 1
fi

echo "[clawguard] Validating policy schema: ${POLICY_FILE}"
python3 "${REPO_ROOT}/skill/clawguard/scripts/policy_verifier.py" --policy "${POLICY_FILE}"

echo "[clawguard] Linting policy with NVIDIA OpenShell..."
openshell policy lint "${POLICY_FILE}"

if [[ "${DRY_RUN}" == "1" ]]; then
  echo "[clawguard] DRY_RUN=1 set; skipping sandbox launch."
  exit 0
fi

echo "[clawguard] Launching OpenShell sandbox '${SANDBOX_NAME}'..."
openshell sandbox run \
  --name "${SANDBOX_NAME}" \
  --policy "${POLICY_FILE}" \
  --workdir "${SANDBOX_WORKDIR}" \
  --mount "${REPO_ROOT}/demo_repo:${SANDBOX_WORKDIR}" \
  -- python3 /sandbox/run_cli.py --scenario untrusted_pr_ci_fix
