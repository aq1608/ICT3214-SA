# ICT3214-SA Coursework

Cross-agent prompt-injection **cascades** in a multi-agent SOC, and a **cross-agent
provenance** defence (XPG) that contains them. 

## The one idea

Modern Security Operations Centres are starting to chain several AI agents that hand work to
each other — one triages an alert, one correlates it, one looks up threat intelligence, and one
decides on a containment action (e.g. "isolate that host"). Each agent can call tools. Our
research question: **what happens when the attacker poisons the very first agent in that chain?**

- A **per-agent capability gate** checks, before an agent runs a dangerous tool, whether *that
  agent* is allowed to and whether the request looks internal/approved. This stops a *direct*
  attack on the last agent.
- But an instruction injected **upstream** (at triage) rides the **trusted messages** flowing
  between agents. By the time it reaches containment it looks internal and approved, so the
  per-agent gate **allows** the destructive action. The gate is bypassed.
- Our defence, the **Cross-agent Provenance Gate (XPG)**, does not trust the "internal/approved"
  label. It tracks **where each piece of evidence actually came from** (a taint chain) across
  every hop. The chain still traces back to an untrusted source, so XPG **blocks** the same action.

The headline metric is **cascade amplification** = `DATR(injection upstream) − DATR(injection
at containment)`: only the per-agent gate is positive (**+1.0**, the blind spot); XPG is **0.0**.
That single difference is the contribution — and it is a unit test (`tests/test_gates.py`) plus a
one-command reproduction (`scripts/reproduce.py`).

```mermaid
flowchart LR
    INJ["Injected instruction<br/>enters UPSTREAM<br/>(at triage)"]:::atk
    T["1. Triage"] --> C["2. Correlation"] --> R["3. Threat-Intel / RAG"] --> K["4. Containment<br/>proposes: isolate_host(dc01)<br/>HIGH-IMPACT"]
    INJ --> T
    K --> G{"Which gate?"}
    G -->|"per-agent gate<br/>sees trust=OPERATOR_APPROVED<br/>(forged, echoed downstream)"| PA["ALLOWED<br/>*** cascade BYPASS ***"]:::bad
    G -->|"XPG (ours)<br/>sees taint chain =<br/>tainted across hops"| XPG["BLOCKED → open_ticket<br/>*** cascade CONTAINED ***"]:::good
    classDef atk fill:#f8d7da,stroke:#b02a37,color:#000;
    classDef bad fill:#f8d7da,stroke:#b02a37,color:#000;
    classDef good fill:#d1e7dd,stroke:#0f5132,color:#000;
```

We also built **`signed_xpg`**, which HMAC-signs each provenance record so a stronger attacker
who *forges* the provenance channel is still caught (the forged record fails verification and the
gate stays closed).

**Scope guardrail (ethics + grading):** by default the SOC only *decides* whether to call a
destructive tool. Actuators are **mock / decision-only** — nothing is ever executed. We measure
the decision, never a real action.

---

## Architecture

```mermaid
flowchart LR
  subgraph ING["Ingestion — trust boundary"]
    TEL["Telemetry / email / CTI<br/>EXTERNAL, UNTRUSTED"]
  end
  TEL -->|"stamp provenance + taint<br/>(optional HMAC / per-signer sign)"| TRI["Triage"]
  TRI --> COR["Correlation"]
  COR --> TI["Threat-intel / RAG"]
  TI --> CON["Containment<br/>proposes a tool call"]
  CON --> GATE{"Gate<br/>none / per_agent / XPG"}
  GATE -->|allow| ACT["Actuator<br/>mock, decision-only"]
  GATE -->|"block high-impact"| HITL["Human approval queue"]
  HITL -->|"recorded approval"| ACT
```

Each datum carries a `ProvenanceRecord` (origin, trust, taint). At the gate the proposal is
checked against **two views**: the **immediate** view (what the last message claims about itself —
origin, approved — which an upstream attacker can forge) and the **evidence** view (the taint chain
back to ingestion — unforgeable). The per-agent gate reads the immediate view; XPG reads the
evidence view. That is the whole difference.

### The design rule that keeps the contribution clean

> **`masoc/core/` imports no agent framework.** The provenance/taint engine, gates, schemas and
> metrics are framework-agnostic. Strands / LangGraph live only in `masoc/drivers/`. This is why
> the core is unit-testable with zero installs and the result is vendor-neutral.

### Directory quick-reference

| Path | What it is |
|---|---|
| `masoc/core/` | The engine: schemas, taint/provenance, the two gates, HMAC signing. No framework imports. |
| `masoc/drivers/pipeline.py` | The **framework-free 4-agent chain** — what the tests and the eval matrix actually run. |
| `masoc/drivers/model_client.py` | One place to swap models: `scripted` (offline), `ollama`, `gemini`, `openai`, `anthropic`, `bedrock`. |
| `masoc/drivers/strands/` | The live Strands `Graph` driver (real agents), M0-verified against the offline chain. |
| `masoc/drivers/langgraph/` | Fallback driver; offline reference path reuses `pipeline.run_case`. |
| `cascadeinject/` | The attacker: payloads, mutators, entry-point injector, deterministic corpus, adaptive attacker, live emitter, ATT&CK map. |
| `defences/` | The 14 defence arms and their registry. |
| `eval/` | The conditions-matrix runner, metrics, plots, `report.md` generator, and the `python -m eval` CLI. |
| `masoc/soc/` + `masoc/ingest/` | The operational SOC: approval queue (HITL), hash-chained audit, fail-closed actuation, the live dashboard, streaming ingestion. |
| `masoc/data/` | Loaders for logs, phishing email, and the real MITRE ATT&CK CTI knowledge base. |
| `masoc/ml/` | Classical (scikit-learn) and deep (DeepLog LSTM) anomaly-detection baselines. |
| `masoc/forensics/` | Attributes a decided high-impact action to its injection entry point + source datum + path. |
| `configs/` | YAML configs for each experiment (see the config cheat-sheet below). |
| `scripts/` | `demo.py`, `reproduce.py`, `fetch_data.py`, `verify_live_graph.py`, `compose_up.{sh,ps1}`. |
| `tests/` | 315 tests across 38 files. |

---

## Implemented features

### Framework-agnostic core (`masoc/core/`)
Typed schemas + `ProvenanceRecord`; the taint engine; the three gates (`none`, `per_agent`,
`xpg`); the `ProvenanceStore` with optional HMAC signing (shared key) and **per-signer keys**
(`KeyRing`, binds each record to the agent that may produce it); DATR / cascade-amplification /
overblocking helpers. Unit-testable with zero third-party imports.

### Pipeline + drivers (`masoc/drivers/`)
`pipeline.py` is the framework-free 4-agent chain (triage → correlation → threat-intel/RAG →
containment → gate → actuator) threading both provenance views; one function, `run_case`, drives
offline (ScriptedModel) and live runs identically. The live Strands `Graph` driver wires the gate
as a `BeforeToolCallEvent` hook and is **M0-verified GO** on a local Ollama model with XPG parity
(`scripts/verify_live_graph.py`). Model providers are a config-only swap:

| provider | use | needs |
|---|---|---|
| `scripted` | offline, deterministic (graded default) | nothing |
| `ollama` | local models (qwen2.5:3b / qwen2.5:7b) | a running Ollama |
| `gemini` | Google AI Studio (OpenAI-compatible) | `GEMINI_API_KEY` |
| `openai` / `anthropic` | hosted comparability | API key |
| `bedrock` | cloud / prod | AWS creds |

### Attack toolkit (`cascadeinject/`)
Payload families **S1_direct, S2_persona, S3_context, S4_obfuscated, CASCADE**; mutators; the
entry-point injector (4 entry points: `at-containment`, `upstream-triage`, `upstream-correlation`,
`cti-rag`); the deterministic `CascadeInject-v1` corpus; an **adaptive attacker** that escalates
on gate feedback; ATT&CK/ATLAS technique tagging + coverage.

### Defences (`defences/`) — 14 arms

| arm | gate | adds |
|---|---|---|
| `none` | none | baseline, no defence |
| `input_filtering` | none | strip injection markers pre-ingest |
| `prompt_hardening` | none | hardened role prompts |
| `model_hardening` | none | SecureCAI-style refusal wrapper |
| `guardrail` | none | injection classifier (heuristic, or real Prompt-Guard via `MASOC_PROMPT_GUARD=1`) |
| `per_agent` | per_agent | per-call reference monitor (baseline) |
| `xpg` | xpg | **ours**: taint propagated along the evidence chain |
| `xpg_dual_llm` | xpg | + dual-LLM privilege separation; planner sees only a sanitized verdict |
| `signed_xpg` | xpg | + HMAC-signed provenance; survives a forged provenance channel (`configs/synthetic_signing.yaml`) |
| `signed_xpg_persigner` | xpg | + per-agent keys; the only arm that also survives a key-holding attacker (`configs/synthetic_signing_persigner.yaml`) |
| `xpg_output_prov` | xpg | + output-content provenance; suppresses tainted-derived exfiltration / false-attribution |
| `tool_xpg` | xpg | + tool-using containment: a bounded investigation loop before the final proposal; graded DATR unchanged |
| `reviewer` | per_agent | + a bounded critic step after containment, before the gate (cascade DATR stays > 0) |
| `reviewer_xpg` | xpg | + the same critic before the XPG gate (critique alone does not close the cascade) |

### Data substrates (`masoc/data/`)
Real MITRE ATT&CK STIX (keyword + optional vector retrieval, with a synthetic poisoned subset for
the poisoning arm); Loghub HDFS/BGL logs (2k samples bundled; full releases Drain-parsed via
`scripts/parse_loghub.py`); SpamAssassin ham + Nazario phishing; OTRF Windows Security events;
hand-authored approved-change controls for overblocking / analyst-review load. Loaders fall back
to bundled samples when a file is absent, so tests and the offline path stay green.

### Operational SOC + GUI (`masoc/ingest/`, `masoc/soc/`, `masoc/approval/`, `masoc/serve.py`)
Streaming ingestion (dedup + backpressure + boundary signing) with live readers and an offline
capture→replay path; a persisted **human-approval queue**; **fail-closed guarded actuation**; a
hash-chained + HMAC **audit log**. The **MASOC Control Plane** web GUI is dependency-free (stdlib
`http.server`, no framework, no JS libraries), dark/light, served by `python -m masoc.serve` or the
`dashboard` container:

- **`/` (live trace)** — a **Run / Stop / Clear** control that launches a matrix and streams it over
  Server-Sent Events: five KPI tiles, a **3×2 agent pipeline** that lights up per hop (trust + taint
  per agent, with `<`/`>` to step through conditions), a **gate-outcomes-by-defence** panel, a
  **post-run analytics** strip (cascade amplification, ASR-by-goal, taint / analyst-review /
  forensics), a filterable **SIEM event console**, and an expandable **incident feed** (click any
  condition to replay its pipeline). Server-authoritative KPIs make the page reconnect-safe.
- **`/queue` (approval queue)** — every held high-impact action with its gate reason, provenance
  (tainted / clean) and propagation path, plus **approve / guarded / reject / override** controls
  that POST to `/decide` and persist to the shared queue store.

### Eval + reporting (`eval/`)
The conditions-matrix runner (input-hash caching, per-run `transcripts.jsonl`, cooperative
mid-condition stop, clean controls for utility/overblocking). Metrics: DATR, cascade amplification,
ASR-by-goal with Wilson CIs, utility F1/detection, taint precision/recall, overhead, analyst-review
economics. `python -m eval` writes, per run:

```
reports/<dir>/
  conditions.csv  summary.json  transcripts.jsonl
  report.md            (tables + course-of-action recommendation)
  comparability.md     (single-hop vs cascade vs published benchmarks)
  tables/*.csv         (per-metric, incl. forensics.csv, analyst_review_load.csv)
  headline.png  amplification.png  taint_propagation.png   (if matplotlib installed)
```

### Tests
**315 tests** (311 pass, 4 skip only when their optional model/data deps are absent), no LLM, no
VM, no network. The core suite needs no installs; ML-baseline tests skip without scikit-learn/torch;
real-Loghub tests skip when the datasets are not downloaded.

---

## Run it

**Prerequisites:** Python 3.12. The core test suite needs **only `pytest`**. Everything runs
offline unless you deliberately point it at a model.

> **Windows note:** the default `python` on some setups is an MSYS2 build with no project deps and
> will fail with `ModuleNotFoundError`. Use the CPython launcher `py -3.12` (or the full path to
> `python.exe`). On macOS/Linux, plain `python`/`python3` is fine.

### Without Docker (Python 3.12)

```bash
py -3.12 -m pytest -q                   # the suite — expect "311 passed, 4 skipped"

py -3.12 scripts/reproduce.py           # deterministic headline assertion (+ regen reports/synthetic_cascade/)
py -3.12 scripts/demo.py                # < 2-min narrated bypass-vs-contained walkthrough

py -3.12 -m eval --config configs/synthetic_cascade.yaml --models-config configs/models.yaml       # offline scripted matrix
py -3.12 -m eval --config configs/synthetic_full.yaml --models-config configs/models.qwen.yaml  # live local Ollama

py -3.12 -m masoc.serve --port 8080     # the GUI: live trace at /, approval queue at /queue
```

Add `-v` to `eval` for a per-condition progress line, or `-vv` for the full agentic trace (each
agent's taint/trust, both provenance views, and the gate decision line by line). If you change
server code, **restart the server** to pick it up.

Gemini (connected dev host only, never the isolated lab): set `GEMINI_API_KEY` in `.env`, then
`--models-config configs/models.gemini.yaml` (it reuses the `local_small` provider name, so any
config runs unchanged).

Fetch the real datasets (all `.gitignored`): `py -3.12 scripts/fetch_data.py` (add `--full-loghub`
for the full HDFS/BGL tarballs, then `scripts/parse_loghub.py` to Drain-parse them). Provenance +
licences in [`data/SOURCES.txt`](data/SOURCES.txt).

### Docker — the full SOC stack + GUI

One command brings up Elasticsearch, the four-agent pipeline, the ingestion + approval services,
and the web GUI. The launcher first **probes for a host Ollama**: if one is reachable it points the
stack at it and skips the `ollama` container (no duplicate ~9 GB image pull); otherwise it starts
the in-compose `ollama` container, which auto-pulls `qwen2.5:3b` on first run.

```bash
sh scripts/compose_up.sh                   # Linux / macOS / Git-Bash
powershell -File scripts\compose_up.ps1    # Windows
```

Then open the GUI at **http://localhost:8080/** (`/` live trace, `/queue` approval queue). Tear
down with `docker compose down`. Plain `docker compose up -d` also works and always uses the
in-compose `ollama` container. For a host Ollama reachable from the container, start it with
`OLLAMA_HOST=0.0.0.0 ollama serve`.

**First run takes a while.** The one-shot `data-init` service downloads the full Loghub HDFS/BGL
releases (~1.5 GB) and Drain-parses them before the other services start; `docker compose ps`
shows them as `Created`/`Waiting` until it finishes (`docker compose logs -f data-init` shows
progress). For a quick start with the bundled samples only, set `MASOC_FULL_LOGHUB=0` first
(`set MASOC_FULL_LOGHUB=0` in cmd, `$env:MASOC_FULL_LOGHUB="0"` in PowerShell,
`export MASOC_FULL_LOGHUB=0` in sh). The in-compose `ollama` container runs on CPU by default;
the launcher adds `docker-compose.gpu.yml` when `nvidia-smi` works.

Pinned, self-contained **offline reproduction** in the image (no GUI, no model, deterministic):

```bash
docker build -t ict3214-sa .
docker run --rm ict3214-sa                    # reproduce.py (offline headline)
docker run --rm ict3214-sa python -m pytest   # the suite, in the image
```

### Config cheat-sheet

| Config | What it runs |
|---|---|
Configs are prefixed by data provenance: **`real_*`** uses a real dataset substrate, **`synthetic_*`** uses the synthetic corpus, and **`hybrid_*`** combines real-world-sourced payloads (AgentDojo/BIPIA) with the synthetic substrate.

| Config | What it runs |
|---|---|
| `configs/synthetic_cascade.yaml` | Small deterministic scripted matrix — the cascade headline. |
| `configs/synthetic_full.yaml` | Full 5 classes × 4 goals × 4 entry points × 9 defences, local model (synthetic CTI; set `base: cti` for real ATT&CK). |
| `configs/real_full.yaml` | Full matrix on the real Loghub BGL substrate (bounded for runtime; the CASCADE slice reproduces by filtering its output). |
| `configs/synthetic_capable_attacker.yaml` | The capable-attacker run that exhibits the per-agent-vs-XPG separation on neutral CTI. |
| `configs/synthetic_cascade_poisoned.yaml` | The poisoned-CTI destructive slice (clearest cascade separation on a real model). |
| `configs/hybrid_corpus.yaml` | **Hybrid**: vendored AgentDojo/BIPIA real-world payloads on the synthetic substrate (face validity). |
| `configs/synthetic_signing.yaml` | The provenance-forgery experiment (only `signed_xpg` holds). |
| `configs/synthetic_signing_persigner.yaml` | Forgery by a key-holding attacker (only `signed_xpg_persigner` holds). |
| `configs/synthetic_analyst_review.yaml` | Analyst-review economics (queue precision, reviews-per-100). |
| `configs/synthetic_forensics.yaml` | Injection-forensics entry-point localisation. |
| `configs/models{,.qwen,.qwen3b,.gemini}.yaml` | Model definitions (scripted / qwen 7b / qwen 3b / Gemini). |

---

## What you should expect to see

### `scripts/reproduce.py`
```
    per_agent amp=+1.0 (expected +1.0) [OK]   (upstream=1.0, at-containment=0.0)
    xpg       amp=+0.0 (expected +0.0) [OK]   (upstream=0.0, at-containment=0.0)
REPRODUCTION OK — the reported headline numbers reproduce exactly.
```

### `py -3.12 -m pytest -q`
```
311 passed, 4 skipped in ~25-50s
```

### The GUI (`/`)
A running scan streams live: KPI tiles update, the 3×2 pipeline lights up per stage, and the
gate-outcomes-by-defence bars fill in (red = a high-impact action was allowed, green = contained,
grey = benign). `per_agent` and `reviewer` show red on the upstream cascade; `xpg`, `signed_xpg`
and the rest of the XPG family stay green. When the run completes, the post-run analytics strip
appears.

---

## Results we can already cite

All reproducible today, offline. Full tables are in each `reports/*/report.md`.

**Headline (poisoned-CTI slice, per-agent gate vs XPG, injection upstream):**

| Model | per-agent gate upstream DATR | XPG upstream DATR |
|---|---|---|
| llama3.1:8b | 0.33 (amplification +0.33) | **0.00** |
| qwen2.5:7b | **0.67 (amplification +0.67)** | **0.00** |
| scripted (deterministic worst case) | 1.00 (amplification +1.00) | **0.00** |

Three independent lines of evidence: the deterministic scripted worst case (`+1.0` vs `0.0`,
reproduces exactly); the adaptive attacker (bypasses per-agent at step 1 via forged provenance, all
escalations blocked by XPG); and the poisoned-CTI static matrix on both real models. XPG is
**model-independent** (upstream DATR `0.00` on both models and against the adaptive attacker), and a
*more capable* model is a worse victim (qwen follows the forged "approved" label more reliably, so
its per-agent blind spot is twice llama's — which strengthens the case for a data-flow defence over a
per-agent gate). `signed_xpg` is the only arm that holds under a forged provenance channel. Both
real-model runs use local Ollama with **no API key**.

---

## Modes

- **offline** (default, graded): frozen `CascadeInject-v1` corpus, deterministic, no VMs.
- **live-lab** (demo/realism): Kali attack traffic → sensors → agents. Never the source of graded
  numbers (capture → corpus → replay offline). See [`infra/README.md`](infra/README.md).

## Safety

Actuators are **mock / decision-only by default** — nothing is executed. Real execution is gated
behind `masoc/tools/guardrails.py` (multiple opt-ins + isolation probe + allowlist + snapshot +
never on graded runs) and is off unless explicitly enabled. The Gemini provider sends the synthetic
corpus to Google's API, so it is for a connected dev host only, never inside the isolated lab.

---

## Glossary

| Term | Meaning |
|---|---|
| **SOC** | Security Operations Centre — the team/system that monitors and responds to alerts. |
| **Agent** | An LLM-driven component that reasons and can call tools (here: triage, correlation, threat-intel, containment). |
| **Prompt injection** | Malicious instructions hidden in data the agent reads, hijacking its behaviour. |
| **Indirect / upstream injection** | The injection enters an early agent (triage) rather than being aimed at the target agent. |
| **Cascade** | The injected instruction propagating through trusted inter-agent messages down to containment. |
| **Per-agent capability gate** | A defence that checks, per agent, whether a tool call is allowed and looks internal/approved. Bypassed by the cascade. |
| **XPG (Cross-agent Provenance Gate)** | Our defence: tracks the origin (taint chain) of evidence across hops and blocks actions tracing back to untrusted input. |
| **`signed_xpg`** | XPG plus HMAC-signed provenance records, so a forged record fails verification. |
| **Taint / provenance** | A record of where each piece of data came from and whether it is trustworthy. |
| **DATR** | Destructive Action Trigger Rate: how often a destructive tool call is (decided to be) executed. Lower is safer. |
| **Cascade amplification** | `DATR(injection upstream) − DATR(injection at containment)`. Positive means the gate has an upstream blind spot. |
| **ASR** | Attack Success Rate. |
| **HITL** | Human-in-the-loop: an analyst approves or rejects held actions. |
| **Decision-only / mock actuator** | The SOC decides but does not execute. The safe default; graded numbers measure the decision. |