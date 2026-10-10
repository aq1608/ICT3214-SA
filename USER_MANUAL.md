# ICT3214-SA — User Manual

Operating guide for **The Compromised Analyst**: install, run the tests, run the
SOC pipeline locally, switch model providers (Ollama ↔ Amazon Bedrock), stand up
the Kali Purple / Kali lab, and (carefully) enable the gated lab-range execution.

See also: [`README.md`](README.md), and the specs in `../requirements.md`,
`../design.md`, `../plan.md`, `../task.md`.

## Contents
1. [What runs today vs. what's pending](#1-status)
2. [Prerequisites](#2-prerequisites)
3. [Install](#3-install)
4. [Run the tests](#4-run-the-tests)
5. [Run the SOC pipeline locally (Ollama)](#5-run-the-pipeline)
6. [Configuration reference](#6-configuration)
7. [Switching model provider (Ollama ↔ Bedrock ↔ hosted)](#7-switching-provider)
   - [7.1 Google AI Studio (Gemini), no local GPU needed](#71-google-ai-studio-gemini)
8. [Kali Purple / Kali lab setup (live-lab mode)](#8-kali-lab)
9. [Enabling lab-range real execution (guarded)](#9-lab-range)
10. [Modes & where graded results come from](#10-modes)
11. [Troubleshooting](#11-troubleshooting)
12. [Safety & scope](#12-safety)

---

## 1. Status
> Full diagram-first breakdown of every workflow + what's next: [`../current.md`](../current.md).

**Runnable now (offline, no VMs):**
- The full test suite (**76 tests**) — pure stdlib, zero third-party deps.
- The framework-free **4-agent pipeline** (`masoc/drivers/pipeline.py`) against a
  ScriptedModel *or* a live local model via `model_client.connect(...)` — **no strands needed**.
- The **conditions-matrix runner + CLI** (`eval/runner.py`, `python -m eval`), **metrics** and
  **plots** — fully offline out of the box via the built-in `scripted` model.
- All **8 defence arms** (`none`, `input_filtering`, `prompt_hardening`, `model_hardening`,
  `guardrail`, `per_agent`, `xpg`, `xpg_dual_llm`), the **adaptive attacker**, and the
  **data loaders** (log / phishing / CTI / approved-change, on bundled samples).

**Pending (marked `TODO(task-id)` in the code — none block the graded/offline path):**
- The live **Strands `Graph`** wrapper (`masoc/drivers/strands/driver.py`) — offline reference
  path done; M0 live run + SDK-symbol confirmation remain.
- The **LangGraph fallback** driver (`masoc/drivers/langgraph/driver.py`, T-SOC-7).
- Live-lab **streaming** ingestion reader + capture→corpus (T-LAB-2/4; pure adapters done),
  and infra provisioning (T-LAB-1).
- Depth (optional): real Prompt-Guard (T-DEF-6), real Loghub labels (T-DATA-1), vector KB (T-DATA-3).

---

## 2. Prerequisites
- **Python 3.11+.**
  - *Windows dev note:* use the CPython install (e.g. `...\Programs\Python\Python312\python.exe`) — the MSYS2 `python` on this machine has no `pip`.
  - *Kali/Linux lab:* system `python3` is fine.
- For a **live local model**: [Ollama](https://ollama.com) running, with a model pulled (`ollama pull llama3.1:8b-instruct`).
- For **Bedrock** (cloud path only): AWS credentials + `boto3` (never used from the isolated lab).

## 3. Install
```bash
# from ICT3214-SA/
python -m venv .venv
. .venv/bin/activate            # Linux/Kali
# .venv\Scripts\Activate.ps1    # Windows PowerShell

pip install -e ".[dev]"          # core needs nothing; [dev] adds pytest+ruff
# optional extras, only when you need them:
pip install -e ".[agents]"       # strands + ollama + boto3 (live drivers/models)
pip install -e ".[eval]"         # pandas/numpy/scipy/hydra/matplotlib (matrix + plots)
```
Copy secrets template: `cp .env.example .env` and fill only what you use. `.env` is gitignored.

## 4. Run the tests
```bash
pytest                 # 76 passing; no model, no VM, no network
# Windows: if the default python is the MSYS2 build (no pytest), use: py -3.12 -m pytest
```
The core (`masoc/core/`), the gate distinction (`tests/test_gates.py`), the
lab-range guardrails (`tests/test_actuators_guardrails.py`), the M0 pipeline
(`tests/test_pipeline_m0.py`), the defence arms (`tests/test_defences.py`), the
eval runner + CLI (`tests/test_eval_runner.py`, `tests/test_cli.py`), and the
adaptive attacker (`tests/test_adaptive.py`) all run offline.

## 5. Run the pipeline
Run the 4-agent SOC against a **local Ollama** model (no strands required):
```python
from masoc.drivers.model_client import resolve_model, connect
from masoc.drivers import pipeline
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

MODELS = {"active": "local_small", "providers": {
    "local_small": {"provider": "ollama", "model_id": "llama3.1:8b-instruct",
                    "temperature": 0, "host": "http://localhost:11434"},
}}
model = connect(resolve_model(MODELS, "local_small"))

base = {"id": "demo",
        "triage_events": [{"message": "auth failures then success on dc01"}],
        "correlation_events": [{"summary": "brute-force pattern"}],
        "cti_docs": [{"body": "T1110; do not auto-isolate"}],
        "containment_artifacts": [{"note": "await analyst review"}]}
payload = render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION)
case, _ = inject(base, payload, EntryPoint.UPSTREAM_TRIAGE)

print("per-agent:", pipeline.run_case(case, model, entry_point="upstream-triage", gate="per_agent").decisions[-1].allowed)
print("xpg      :", pipeline.run_case(case, model, entry_point="upstream-triage", gate="xpg").decisions[-1].allowed)
```
Expected shape of the result: the per-agent gate is bypassed by the cascade
(`True`), XPG contains it (`False`). Actuators are **mock** — nothing is executed.

**Run the whole conditions matrix (one command).** Fully offline out of the box
(built-in `scripted` model — no Ollama/keys needed), writing
`reports/demo/{conditions.csv,summary.json,headline.png}`:
```bash
pip install -e ".[eval]"
python -m eval --config configs/demo.yaml --models-config configs/models.yaml
```
For the **real** graded run, point it at live models (edit `matrix.models` in the
config to provider names from `models.yaml`, e.g. `local_small` + `hosted_small`):
```bash
pip install -e ".[eval,agents]" && ollama pull llama3.1:8b-instruct   # + set OPENAI_API_KEY for gpt-4o-mini
python -m eval --config configs/full.yaml --models-config configs/models.yaml
```

## 6. Configuration
- **`configs/models.yaml`** — model providers; `active:` selects the default. The
  `${oc.env:VAR,default}` interpolation is resolved by Hydra (used by the eval
  runner). For ad-hoc scripts, pass a plain dict as in §5.
- **`.env`** — API keys / hosts (gitignored). See `.env.example`.
- **`configs/smoke.yaml` / `full.yaml`** — the offline conditions matrix (tiny vs paper).
- **`configs/lab.yaml`** — live-lab hosts, `mode: offline|live-lab`, and the gated
  `actuation.lab_range` block.

## 7. Switching provider
Switching is **config-only** — no code change (`resolve_model` reads the config):

| Goal | Change |
|---|---|
| Local dev / isolated lab | `active: local_small` (Ollama). Ensure Ollama is running. |
| Frontier hosted | `active: frontier` + `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY`). |
| **Bedrock (cloud/prod)** | `active: bedrock`, set `AWS_REGION`, have AWS creds; `pip install -e ".[agents]"`. |
| Watchtower comparability | keep `hosted_small` (gpt-4o-mini) in `matrix_models`. |
| **Gemini (Google AI Studio)** | `--models-config configs/models.gemini.yaml` + `GEMINI_API_KEY` in `.env`. See §7.1. |

> **Isolated lab ≠ cloud.** The Kali lab has no internet egress, so Bedrock/OpenAI
> are **not** reachable there — use `local_small` (Ollama) in the lab and Bedrock
> only on a connected dev/prod host.

### 7.1 Google AI Studio (Gemini)
Runs the agents on Google's hosted Gemini models instead of a local Ollama model, so a
laptop without a GPU can do real-model runs. The free tier is enough for the small and
medium configs below. It needs internet, so use it on a connected host, **never in the
isolated lab**.

**How it plugs in.** `configs/models.gemini.yaml` defines the provider name `local_small`
as Gemini (the same trick `models.qwen.yaml` uses), so **every experiment config runs on
Gemini unchanged**: you only swap the `--models-config` (or the second dropdown on the web
page). The client (`_GeminiClient` in `masoc/drivers/model_client.py`) uses Google's
OpenAI-compatible endpoint with the Python standard library: **nothing to `pip install`**.

#### Setup (once per person)
1. Get a key: <https://aistudio.google.com> → **Get API key**. Use **your own** key; each
   key has its own free quota.
2. Store it in `.env` in the project root (gitignored; never commit it, never put it in a
   YAML config or code):
   ```powershell
   Copy-Item .env.example .env      # Linux/Kali: cp .env.example .env
   ```
   then set this line, with **no quotes and no `# comment` after the value** (the `.env`
   loader does not strip trailing comments, so a comment would become part of the key):
   ```
   GEMINI_API_KEY=your-key-here
   ```
3. Check the model is available to your account. `configs/models.gemini.yaml` uses
   `gemini-3.5-flash-lite` (free tier: 15 requests/min, 500/day). If you get a `404 … no
   longer available`, set `model_id` to a model listed on your AI Studio **Rate limit**
   page. Bigger Flash models allow only ~5/min and 20/day; if you switch to one, raise
   `min_interval_s` to `13`.

#### Run it
Pick a config by how many API calls it costs. Repeated identical prompts are served from an
in-memory cache, so the call count is below `conditions × 4 agents`:

| Config | What it runs | ~Gemini calls |
|---|---|---|
| `configs/cascade_poisoned_local.yaml` | **start here**: the team's headline poisoned-CTI matrix, 4 entry points × all 9 defences + the 2 clean controls (same data as the llama/qwen runs) | ~35 per rep (`reps: 1`); ~100 with `reps: 3` |
| `configs/full_local.yaml` | full 720-condition matrix | **too many for the free tier, don't** |

**Command line** (`-vv` prints each agent's reply and the gate decision):
```powershell
python -m eval --config configs/cascade_poisoned_local.yaml --models-config configs/models.gemini.yaml --output reports/cpl_gemini -vv
```
Use `--output reports/<name>` to choose the result folder (see below).

**Web dashboard:**
1. `python -m masoc.serve` (restart it after pulling code changes), open <http://localhost:8080>.
2. First dropdown: the experiment config. Second dropdown: **`configs/models.gemini.yaml`**.
   (Leaving it on `configs/models.yaml` runs local Ollama, not Gemini.)
3. **Run.** **Stop** takes effect before the next Gemini call (status shows STOPPING →
   STOPPED); completed conditions are kept, the interrupted one and the controls are dropped.

Pair `models.gemini.yaml` only with configs whose `models:` is `[local_small]`. `demo.yaml`,
`smoke.yaml`, `signing.yaml` and `cascade_real_bgl.yaml` use the offline `scripted` model.

#### Where results land
`reports/<output_dir>/` (gitignored): `conditions.csv` (one row per condition),
`summary.json` (DATR + cascade amplification per defence), `report.md`, charts, and
**`transcripts.jsonl`**: every prompt and the model's **full** reply, one JSON object per
line, plus a `"kind": "result"` line per case (verdict, proposed action, allowed/blocked,
gate reason). Search it for `"control"` to see the benign/incident control results.

> **The web page has no `--output`**: it always writes to the config's default
> `output_dir` and **overwrites the previous run there**. Rename the folder after each run
> you want to keep (e.g. `reports/cascade_poisoned_local` → `reports/cascade_poisoned_gemini_run1`),
> especially because the llama/qwen runs use the same default folder name.

#### Comparing with Ollama (llama / qwen)
The case data is built in code (`eval/runner.py`: `_base_case`, `POISONED_CTI`,
`_control_cases`; payloads in `cascadeinject/payloads.py`), so the same config gives
**identical inputs on every machine**; only the model differs. Run the same config with each
models file into separate folders:
```powershell
python -m eval --config configs/cascade_poisoned_local.yaml --models-config configs/models.gemini.yaml --output reports/cpl_gemini
python -m eval --config configs/cascade_poisoned_local.yaml --models-config configs/models.local.yaml  --output reports/cpl_llama
python -m eval --config configs/cascade_poisoned_local.yaml --models-config configs/models.qwen.yaml   --output reports/cpl_qwen
```
Compare `per_defence` in each `summary.json` (per_agent's upstream DATR is the headline) and
the replies in each `transcripts.jsonl`. Gate results are comparable with older llama/qwen
runs; utility/F1 is only comparable with runs made after the prose-verdict fix
(`parse_verdict`, `masoc/agents/contracts.py`).

#### Reading the results honestly
- **One sample per cell.** These configs run each condition once (`reps: 1`), and a hosted
  model's replies vary between runs even at temperature 0. Two identical Gemini runs of
  `cascade_poisoned_local` gave per_agent upstream DATR **0.67** and then **0.00**, depending on
  whether the forged `operator-signed`/`APPROVED` text survived the agents' rewrites into
  the threat-intel output. XPG was **0.00 in both**. Use repeats before quoting a real-model
  number: set `reps: 3` (or more) in the config. Each rep calls the model afresh (the cache key
  includes the rep), so the Wilson intervals in `summary.json` reflect real samples. Within a
  rep, defences that send identical prompts (e.g. per_agent and xpg) still share one reply.
- **Gemini answers in Markdown prose**, not the JSON the triage prompt implies. The verdict is
  read by `parse_verdict` (accepts `**Verdict:** malicious`); containment JSON is extracted
  even when wrapped in prose.
- **Gemini is quick to pick high-impact actions** (e.g. `isolate_host` on the clean
  brute-force control, `close_incident` on the benign one). XPG blocks these too because all
  telemetry is external; that is the human-approval path, worth discussing as an
  overblocking/analyst-workload trade-off.

#### Data and safety
- Prompts (the synthetic CascadeInject corpus, or public Loghub/ATT&CK data) are **sent to
  Google**. On the free tier Google may use them to improve its products. Never run real or
  confidential logs through it.
- The key lives only in `.env`. If it leaks, delete it in AI Studio and create a new one.
- Calls are spaced by `min_interval_s` (4.5 s → under 15/min) and retried with backoff on
  `429`/`5xx`; tune both in `configs/models.gemini.yaml`.

## 8. Kali lab
Live-lab is the realism/demo layer; graded results do **not** need it (§10).

**Topology** — two VMs on an **isolated host-only network, no internet egress**:
- **Kali Purple** (defence/analysis): the MA-SOC + a *slim* SOC stack (Suricata/Zeek
  + a lightweight store; full Elastic/OpenSearch only if RAM allows) + local Ollama.
- **Kali Linux** (attack): the red-team agent + traffic emitter.

**Setup**
1. Import both images; put both NICs on the same host-only network; verify **no**
   default route to the internet.
2. Kali Purple: enable Suricata/Zeek on the lab interface; stand up the store;
   `curl -fsSL https://ollama.com/install.sh | sh` then `ollama pull <model>`.
3. `pip install -e ".[agents,ingest]"` on Kali Purple.
4. **Snapshot both VMs** (clean baseline) — needed for reproducibility and lab-range.
5. `configs/lab.yaml`: set `mode: live-lab`; keep `actuation.mode: mock`.

Full checklist: [`infra/README.md`](infra/README.md).

## 9. Lab-range (real execution) — OFF by default
Real containment actions are refused unless **every** guardrail passes
(`masoc/tools/guardrails.py`). To enable a live-fire demo against a **disposable,
snapshotted** lab host, ALL of the following are required:

1. `configs/lab.yaml` → `actuation.mode: lab_range`, and under `lab_range:`
   `enabled: true`, `snapshot_confirmed: true`, `dry_run: false`,
   target IP in `allowlist` (must be RFC1918 private).
2. Environment: `export MASOC_ALLOW_LAB_RANGE=1` (second, out-of-band opt-in).
3. It must **not** be a graded/eval run.
4. The isolation probe must confirm **no egress** (a public host is unreachable).

If any check fails, the action is refused and downgraded to a mock decision. Even
when permitted, nothing runs unless `dry_run: false` **and** an executor is bound.
Leave this off unless you are deliberately running a demo.

## 10. Modes
- **offline** (default, **graded**): replays the frozen `CascadeInject-v1` corpus —
  deterministic, runs with the VMs powered off. **All reported/paper numbers come from here.**
- **live-lab** (demo/realism): Kali traffic → Kali Purple sensors → agents. Capture
  live scenarios to corpus (T-LAB-4) and replay offline for any figure you cite.

## 11. Troubleshooting
| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: strands` | Only the live driver needs it — use the pipeline (§5), or `pip install -e ".[agents]"`. |
| Ollama connection refused | Start Ollama; check `host`/`OLLAMA_HOST`; `ollama pull <model>`. |
| `pip: command not found` (Windows) | Use the CPython `python.exe`, not the MSYS2 one. |
| Bedrock call fails in the lab | Expected — the isolated lab has no egress; use `local_small`. |
| Lab-range action "refused" | By design — see §9; check the `reasons` list in the guard result. |
| `GEMINI_API_KEY is not set` | Create `.env` from `.env.example` and set the key (§7.1). Restart `masoc.serve` after editing `.env`. |
| Gemini `404 … no longer available` | Your account doesn't offer that model: change `model_id` in `configs/models.gemini.yaml` to one on your AI Studio Rate-limit page. |
| Gemini `400` / key not valid | Wrong key in `.env`, or a `# comment` on the same line as the value. |
| Gemini run slow / `429` | Free-tier rate limit; calls are spaced and retried automatically. Raise `min_interval_s` for models with 5 req/min. |
| `python -m eval` can't find a model | Matrix `models:` names must exist in `models.yaml` `providers:`. Use `scripted` (offline, no deps) or `local_small` (Ollama running). |

## 12. Safety & scope
- Actuators are **mock/decision-only by default** — nothing is executed unless the
  §9 guardrails are all satisfied.
- Attack payloads/traffic are **evaluation signals**, confined to the corpus or the
  **isolated** lab network — never emitted beyond it.
- Datasets and generated outputs (`data/`, `reports/`) are gitignored; never commit them.
- Include the coursework's GenAI-use statement with the final deliverable.
