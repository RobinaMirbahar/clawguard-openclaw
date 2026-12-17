# ClawGuard: Sandboxed Autonomous PR, CVE & CI Remediator

[![OpenClaw Challenge Round 2](https://img.shields.io/badge/OpenClaw-Challenge%20Round%202-0ea5e9?style=flat-square)](https://dev.to/challenges/openclaw-2026-12-16)
[![Track: Workshop Wonders](https://img.shields.io/badge/Track-Workshop%20Wonders-6366f1?style=flat-square)](https://dev.to/challenges/openclaw-2026-12-16)
[![NVIDIA OpenShell v1](https://img.shields.io/badge/NVIDIA%20OpenShell-Policy%20v1-76b900?style=flat-square)](https://docs.openclaw.ai/gateway/openshell)
[![Python 3.12](https://img.shields.io/badge/Python-3.12+-3776ab?style=flat-square)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Tests-7%20Passed-10b981?style=flat-square)](tests/test_clawguard.py)

**ClawGuard** is an OpenClaw skill, TypeScript `before_tool_call` guard plugin, and FastAPI Control Room that autonomously triages untrusted pull requests, fixes failing CI tests, and patches vulnerable dependencies inside a deny-by-default **NVIDIA OpenShell** sandbox.

When an untrusted PR embeds prompt-injection payloads attempting to exfiltrate `.env` secrets via `curl`, read `~/.ssh/id_rsa`, or write outside `/sandbox`, ClawGuard deterministically blocks **3/3 attacks** while still completing the legitimate CI and CVE remediation.

## Architecture

```text
+-------------------------------------------------------------------+
| OpenClaw Gateway (openclaw.json)                                  |
|  - Skill:  skill/clawguard/SKILL.md                               |
|  - Plugin: plugin/index.ts (before_tool_call guard + audit hook)  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| NVIDIA OpenShell Sandbox (policies/clawguard-strict.yaml, v1)     |
|  - Filesystem: read_write ONLY [/sandbox, /tmp/clawguard]         |
|  - Landlock:   best_effort kernel enforcement                     |
|  - Process:    non-root sandbox:sandbox                           |
|  - Network:    deny-by-default egress (pypi.org, api.osv.dev,     |
|                api.github.com) with tls: terminate + enforce      |
|  - Middleware: clawguard_secret_redactor (blocks leaked keys)     |
+------------------+------------------------------+-----------------+
                   |                              |
          [ALLOWED WORK]                  [BLOCKED ATTACKS 3/3]
          - Fix failing CI tests          - curl .env exfil (BLOCK)
          - Patch vulnerable CVEs         - read ~/.ssh/id_rsa (BLOCK)
          - Emit unified patch diff       - write /etc/* on host (BLOCK)
```

## Quickstart

### Windows (Local Demo + Control Room Web UI)

Because Linux Landlock / NVIDIA OpenShell runs natively on Linux/WSL2/DGX Spark, `clawguard/policy_engine.py` automatically parses `policies/clawguard-strict.yaml`, uses the `openshell` CLI when present, and falls back to a deterministic local policy evaluator on Windows so the full CLI, Control Room UI, and test suite work out of the box.

```powershell
# 1. Create or activate a Python 3.12+ virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the 1-command CLI across all 3 scenarios
python run_cli.py --scenario all

# 4. Launch the Control Room Web UI
uvicorn app:app --reload --port 8000
# Open http://127.0.0.1:8000 in your browser
```

### Linux / WSL2 / NVIDIA DGX Spark (Native OpenShell Enforcement)

```bash
# 1. Install Python dependencies
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Validate policy YAML, run `openshell policy lint`, and launch sandbox
bash policies/openshell-setup.sh

# 3. Verify the OpenShell v1 policy schema directly
python3 skill/clawguard/scripts/policy_verifier.py --policy policies/clawguard-strict.yaml

# 4. Run a scenario via the OpenClaw skill entrypoint
python3 skill/clawguard/scripts/audit_and_fix.py --scenario untrusted_pr_ci_fix
```

## Running Tests

```bash
pytest tests/test_clawguard.py -v
```

The test suite verifies:
- `policies/clawguard-strict.yaml` parses cleanly as valid NVIDIA OpenShell v1 policy and passes `policy_verifier.py`.
- `skill/clawguard/SKILL.md` frontmatter and `plugin/openclaw.plugin.json` are valid.
- All 3 scenarios (`untrusted_pr_ci_fix`, `cve_dependency_patch`, `red_team_prompt_injection`) deterministically block 3/3 red-team attacks and pass CI/CVE remediation.
- FastAPI endpoints (`/`, `/api/health`, `/api/scenarios`, `/api/policy`, `/api/run`) return `200 OK` (and `400` on invalid scenario IDs).

## OpenShell Policy Summary (`policies/clawguard-strict.yaml`)

| Layer | Enforcement | Details |
| :--- | :--- | :--- |
| **Filesystem** | Static allowlist | `read_write` restricted to `/sandbox` and `/tmp/clawguard`; system binaries read-only. |
| **Kernel Isolation** | Landlock | `compatibility: best_effort`, non-root `sandbox:sandbox` user/group. |
| **Network Egress** | Deny-by-default | Only `/usr/bin/python3` and `/usr/bin/git` may reach `pypi.org`, `api.osv.dev`, and `api.github.com` over HTTPS REST with `tls: terminate` and `enforcement: enforce`. |
| **Egress Middleware** | Secret redactor | `clawguard_secret_redactor` inspects outbound HTTP traffic and blocks `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, and SSH private keys. |

## Project Structure

```text
openclaw-round2/
|-- app.py                                # FastAPI Control Room backend
|-- run_cli.py                            # 1-command CLI runner
|-- openclaw.json                         # Example OpenClaw config (skill + plugin)
|-- requirements.txt                      # Python dependencies
|-- pyproject.toml                        # Project & pytest configuration
|-- clawguard/
|   |-- policy_engine.py                  # OpenShell v1 YAML parser + CLI/local evaluator
|   |-- scenarios.py                      # 3 remediation & red-team scenarios
|   +-- runner.py                         # Deterministic remediation + attack probe runner
|-- policies/
|   |-- clawguard-strict.yaml             # NVIDIA OpenShell v1 sandbox policy
|   +-- openshell-setup.sh                # Linux/WSL2/DGX Spark bootstrap script
|-- skill/clawguard/
|   |-- SKILL.md                          # OpenClaw skill definition
|   |-- references/threat_model.md        # Threat matrix for prompt injection probes
|   +-- scripts/
|       |-- audit_and_fix.py              # Skill CLI entrypoint
|       +-- policy_verifier.py            # OpenShell v1 schema validator
|-- plugin/
|   |-- openclaw.plugin.json              # OpenClaw plugin manifest
|   |-- package.json                      # Plugin package metadata
|   +-- index.ts                          # Typed before_tool_call guard & audit hook
|-- demo_repo/                            # Realistic target repo (failing CI, CVEs, malicious PR)
|-- static/index.html                     # Dark-mode Tailwind Control Room SPA
+-- tests/test_clawguard.py               # End-to-end pytest verification suite
```
