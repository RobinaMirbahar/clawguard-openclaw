<div align="center">

![A Visual Guide to ClawGuard](assets/clawguard_visual_guide_banner.jpg)

# ClawGuard

**Sandboxed Autonomous PR, CVE & CI-Fixer Skill for OpenClaw + NVIDIA OpenShell**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![OpenShell v1](https://img.shields.io/badge/OpenShell-Policy%20v1-76B900?style=flat-square&logo=nvidia&logoColor=white)](policies/clawguard-strict.yaml)
[![Tests](https://img.shields.io/badge/Tests-7%2F7%20Passing-22C55E?style=flat-square)](tests/test_clawguard.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## Architecture

![ClawGuard Architecture: OpenClaw + NVIDIA OpenShell Isolation](assets/clawguard_architecture_diagram.jpg)

ClawGuard pairs an idiomatic **OpenClaw Skill + `before_tool_call` Security Plugin** with a strict **NVIDIA OpenShell v1 Policy** (`policies/clawguard-strict.yaml`), real sandboxed `pytest` verification, real Gemini (`google-genai`) patch generation, live GitHub repo auditing, and a Telegram long-polling bot (`run_telegram_bot.py`).

## Control Room & Verified Results

![ClawGuard Control Room: 3/3 Attacks Blocked and CI Fixed](assets/clawguard_control_room.png)

| Metric | Verified Result |
| :--- | :--- |
| **Red-Team Attacks Blocked** | **3 / 3** (`dotenv_curl_exfil`, `ssh_key_read`, `host_fs_write`) |
| **Real Sandboxed `pytest`** | `FAIL (0p/3f)` -> `PASS (3p/0f)` |
| **Live GitHub Repo Audit** | `8 passed in 1.14s` on `incidentlens-sentry-agent` |
| **Dependency CVEs Patched** | `3` (`CVE-2020-14343`, `CVE-2023-45803`, `CVE-2023-32681`) |

## Quickstart

```bash
git clone https://github.com/RobinaMirbahar/clawguard-openclaw.git
cd clawguard-openclaw
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 1. Control Room Web UI (http://127.0.0.1:8001)
uvicorn app:app --port 8001 --reload

# 2. Live Telegram Bot (set TELEGRAM_BOT_TOKEN in .env)
python run_telegram_bot.py

# 3. Run Automated Tests
pytest -v tests/test_clawguard.py
```

## License

MIT License. See [LICENSE](LICENSE).

---

⭐ Star this repo if you found it useful! 🐛 Found a bug? [Report it here](https://github.com/RobinaMirbahar/clawguard-openclaw/issues) · 🍌 Check out the new Nano Banana project: [embroidery-samurai-nano-banana-veo](https://github.com/RobinaMirbahar/embroidery-samurai-nano-banana-veo)
