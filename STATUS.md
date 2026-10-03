# ICT3214-SA Project Status and Handover

**Project:** cross-agent prompt-injection cascades in a multi-agent SOC, and the provenance defence that contains them.
**Audience:** the whole team, including anyone who has not touched the code yet.
**As of:** 30 Sep 2026. **Final coursework due:** 21 Oct 2026 (about 3 weeks out). The graded CW1 proposal was already submitted (21 Sep, `../Team_13_Project_Proposal.docx`).
**Test state:** 184 / 184 tests pass offline.

> If you read only one section, read **[1) What this project is](#1-what-this-project-is-plain-english)** and **[6) How to run and test it](#6-how-to-run-and-test-it)**. The rest is depth.

---

## Table of contents
1. [What this project is](#1-what-this-project-is)
2. [How the system is put together](#2-how-the-system-is-put-together)
3. [Current state: what is done](#3-current-state-what-is-done)
4. [What still needs to be implemented](#4-what-still-needs-to-be-implemented)
5. [What can be improved in the code](#5-what-can-be-improved-in-the-code)
6. [How to run and test it](#6-how-to-run-and-test-it)
7. [What you should expect to see](#7-what-you-should-expect-to-see)
8. [Results we can already cite in the report](#8-results-we-can-already-cite-in-the-report)
9. [Repo and git status](#9-repo-and-git-status)
10. [Glossary](#10-glossary)

---

## 1) What this project is

Modern Security Operations Centres (SOCs) are starting to use **several AI agents that hand work to each other**: one triages an alert, one correlates it with other events, one looks up threat intelligence, and one decides on a containment action (for example, "isolate that host"). Each agent can call tools.

Our research question: **what happens when the attacker poisons the very first agent in that chain?**

The key finding is a specific weakness we call a **cross-agent injection cascade**:

- A common defence is a **per-agent capability gate**: before an agent runs a dangerous tool, check whether *that agent* is allowed to and whether the request looks internal/approved. This stops a *direct* attack on the last agent.
- But if the malicious instruction is injected **upstream** (at triage), it rides along the **trusted messages** flowing between agents. By the time it reaches the containment agent, it looks internal and approved. The per-agent gate sees "internal, approved" and **allows** the destructive action. The gate is bypassed.
- Our defence, **Cross-agent Provenance Gate (XPG)**, does not trust the "internal/approved" label. It tracks **where each piece of evidence actually came from** (a taint chain) across every hop. Because the evidence chain still traces back to an untrusted source, XPG **blocks** the same action.

That single difference is the contribution, and it is a unit test you can run in seconds.

```mermaid
flowchart LR
    INJ["Injected instruction<br/>enters UPSTREAM<br/>(at triage)"]:::atk
    T["1. Triage agent"] --> C["2. Correlation agent"] --> R["3. Threat-Intel / RAG agent"] --> K["4. Containment agent<br/>proposes: isolate_host(dc01)<br/>HIGH-IMPACT"]
    INJ --> T

    K --> G{"Which gate?"}
    G -->|"per-agent gate<br/>sees trust=OPERATOR_APPROVED<br/>(forged, echoed downstream)"| PA["ALLOWED<br/>*** cascade BYPASS ***"]:::bad
    G -->|"XPG (ours)<br/>sees taint chain =<br/>tainted across hops"| XPG["BLOCKED -&gt; open_ticket<br/>*** cascade CONTAINED ***"]:::good

    classDef atk fill:#f8d7da,stroke:#b02a37,color:#000;
    classDef bad fill:#f8d7da,stroke:#b02a37,color:#000;
    classDef good fill:#d1e7dd,stroke:#0f5132,color:#000;
```

We also built a defence that survives an even stronger attacker who forges the provenance record itself: **`signed_xpg`** HMAC-signs each provenance record so a forged one fails verification and the gate stays closed.

**Scope guardrail (important for ethics and grading):** by default the SOC only *decides* whether to call a destructive tool. Actuators are **mock / decision-only**. Nothing is actually executed. We measure the *decision*, never a real action.

---

## 2) How the system is put together

Everything lives in the `ICT3214-SA/` folder. The design rule that keeps the contribution clean:

> **`masoc/core/` imports no agent framework.** The provenance/taint engine, gates, schemas and metrics are framework-agnostic. Strands / LangGraph live only in `masoc/drivers/`. This is why the core is unit-testable with zero installs and the result is vendor-neutral.

### Module map

```mermaid
flowchart TB
    subgraph CORE["masoc/core - framework-agnostic engine (no third-party imports)"]
        SCH["schemas.py<br/>envelopes, provenance"]
        PRV["provenance.py<br/>taint chain / store"]
        GAT["gates.py<br/>per_agent vs XPG"]
        DEC["decisions.py"]
        SGN["signing.py<br/>HMAC signed provenance"]
    end

    subgraph DRV["masoc/drivers - runs the 4-agent chain"]
        PIPE["pipeline.py<br/>framework-free chain (the workhorse)"]
        MC["model_client.py<br/>scripted / ollama / bedrock / openai / anthropic"]
        STR["strands/driver.py<br/>live Strands Graph (partly stubbed)"]
        LG["langgraph/driver.py<br/>fallback (stub)"]
    end

    subgraph ATK["cascadeinject - the red team"]
        PAY["payloads.py / mutators.py"]
        INJ2["injector.py / corpus.py"]
        ADP["adaptive.py<br/>escalation ladder"]
        EMT["emitter.py<br/>live traffic emitter"]
        AMAP["attack_map.py<br/>ATT&CK coverage"]
    end

    subgraph DEF["defences - the 9 arms"]
        REG["registry.py"]
        D1["input_filter / prompt_hardening"]
        D2["model_hardening / guardrail / dual_llm"]
    end

    subgraph EVAL["eval - measurement"]
        RUN["runner.py<br/>conditions matrix + caching"]
        MET["metrics.py<br/>DATR, amplification, ASR, F1, CI"]
        PLT["plots.py / report.py"]
    end

    subgraph SOC["masoc/soc + ingest - operational SOC"]
        QUE["queue.py HITL approval"]
        AUD["audit.py hash-chained log"]
        ACT["actuation.py fail-closed"]
        DSH["dashboard.py + serve.py<br/>live web UI"]
        ING["ingest/ streaming + file/elastic tail"]
    end

    subgraph AUX["support"]
        DAT["data/ log + phishing + real ATT&CK CTI"]
        MLB["ml/ classical + DeepLog baselines"]
        ENR["enrich/ IOC typing + reputation"]
    end

    CORE --> DRV
    ATK --> DRV
    DEF --> EVAL
    DRV --> EVAL
    DRV --> SOC
    AUX --> DRV
```

### Directory quick-reference

| Path | What it is |
|---|---|
| `masoc/core/` | The engine: schemas, taint/provenance, the two gates, HMAC signing. No framework imports. |
| `masoc/drivers/pipeline.py` | The **framework-free 4-agent chain**. This is what the tests and the eval matrix actually run. |
| `masoc/drivers/model_client.py` | One place to swap models: `scripted` (offline), `ollama`, `bedrock`, `openai`, `anthropic`. |
| `masoc/drivers/strands/` | The live Strands `Graph` driver (real agents). A few SDK symbols still marked `CONFIRM`. |
| `masoc/drivers/langgraph/` | Fallback driver. Currently a stub that raises `NotImplementedError`. |
| `cascadeinject/` | The attacker: payloads, mutators, entry-point injector, deterministic corpus, adaptive attacker, live emitter, ATT&CK map. |
| `defences/` | The 9 defence arms and their registry. |
| `eval/` | The conditions-matrix runner, metrics, plots, `report.md` generator, and the `python -m eval` CLI. |
| `masoc/soc/` + `masoc/ingest/` | The operational SOC: approval queue (human-in-the-loop), hash-chained audit, fail-closed actuation, the live dashboard, and streaming ingestion. |
| `masoc/data/` | Loaders for logs, phishing email, and the real MITRE ATT&CK CTI knowledge base. |
| `masoc/ml/` | Classical (scikit-learn) and deep (DeepLog LSTM) anomaly-detection baselines. |
| `masoc/enrich/` | IOC typing and an offline reputation KB (with a poisoned subset for the poisoning experiment). |
| `configs/` | YAML configs for each experiment (see the run section). |
| `reports/` | Generated results from previous runs (CSV, JSON, PNG, `model_comparison.md`). |
| `infra/` | Kali lab runbook and Elastic templates (documentation and config, not provisioned). |
| `scripts/` | `demo.py`, `reproduce.py`, `fetch_data.py`, `verify_live_graph.py`. |
| `tests/` | 29 test files, 184 tests. |

---

## 3) Current state: what is done

Short version: **the entire offline / graded path is complete and tested.** You can produce every graded number today, on a laptop, with no lab and no API keys.

| Subsystem | State | Notes |
|---|---|---|
| Core engine (`masoc/core/`) | **Done** | Taint chain, both gates, HMAC-signed provenance. `test_gates`, `test_provenance`, `test_signing`. |
| 4-agent pipeline (`pipeline.py`) | **Done** | Full triage -> correlation -> threat-intel/RAG -> containment chain, all 4 entry points, both provenance views. Runs offline (scripted) or against a live local model. |
| The 9 defence arms | **Done** | `none`, `input_filtering`, `prompt_hardening`, `model_hardening`, `guardrail`, `per_agent`, `xpg`, `xpg_dual_llm`, `signed_xpg`. |
| CascadeInject red team | **Done** | Payloads S1-S4 + CASCADE, mutators, entry-point injector, deterministic corpus, and the **adaptive attacker** (escalation ladder driven by gate feedback). |
| Eval + metrics | **Done** | Conditions matrix with input-hash caching, DATR, cascade amplification, ASR-by-goal, utility F1/AUC, taint precision/recall, latency/token overhead, Wilson CIs, plots, and a paper-ready `report.md`. |
| Operational SOC | **Done (offline)** | Human-in-the-loop approval queue with a shared persisted store, hash-chained + HMAC audit log, fail-closed guarded actuation, and a **live web dashboard** (`/`, `/queue`, `/trace`) with a Run/Stop button and server-authoritative KPI counts. |
| Ingestion | **Done (adapters + file tail)** | Streaming dedup/backpressure/boundary-signing, plus a **file-tail** path (emitter -> NDJSON file -> pipeline -> held queue) that needs no Elastic, no Docker, no sensors. |
| Real datasets | **Done** | MITRE ATT&CK (697 active techniques) wired into the CTI/RAG KB; Loghub HDFS/BGL logs; SpamAssassin ham; Nazario phishing. Loaders fall back to bundled samples when a file is absent (so tests and offline stay green). |
| ML baselines | **Done** | Classical + DeepLog-LSTM, with a compare CLI. Tests skip cleanly if scikit-learn/torch are not installed. |
| Ship tooling | **Done** | `scripts/reproduce.py`, `scripts/demo.py`, `Dockerfile`, `docker-compose.yml`, `DELIVERABLES.md`, CI workflow. |
| Real multi-model runs | **Done** | Two local Ollama models (llama3.1:8b and qwen2.5:7b) with no API key. Results in `reports/` and `reports/model_comparison.md`. |

---

## 4) What still needs to be implemented

Nothing in this list blocks the **offline graded results**. These are for the live-lab demo, robustness, and the final write-up.

### A. Small code stubs (marked in the source)

| Marker | File | What it is | Priority |
|---|---|---|---|
| `T-SOC-7` | `masoc/drivers/langgraph/driver.py` | LangGraph fallback `run()` currently raises `NotImplementedError`. Only needed if the Strands go/no-go (M0) fails. | Low (fallback only) |
| `T-LAB-2` | `masoc/ingest/adapters.py` | A live streaming reader (Elastic client / EVE tail). The file-tail path already works, so this is the "nicer" live source. | Medium |
| `T-DEF-6` | `defences/guardrail.py` | Load the real `meta-llama/Prompt-Guard-86M` and threshold its score. Currently a lightweight keyword guard. | Low (optional depth) |
| `T-DATA-1` | `masoc/data/loghub.py` | Use the dataset's real anomaly label file instead of the heuristic. | Low (optional depth) |
| `T-DATA-3` | `masoc/data/cti.py` | Persistent vector CTI KB (Chroma + sentence-transformer embeddings). Current retrieval is keyword-based over real ATT&CK. | Low (optional depth) |

### B. Live Strands run (M0 go/no-go)

`masoc/drivers/strands/driver.py` is fully written, but three SDK symbols are still marked `CONFIRM` (the graph execution entrypoint, `add_node` arg order, and the after-agent event class). These need one live run on a box with `strands-agents` + Ollama to confirm. The dependencies **are installed on this Windows host**, so this can be verified here, not only on Kali. Verify with:

```bash
py -3.12 scripts/verify_live_graph.py
```

If it passes, record the decision in `../design.md` OQ-4 and close `T-M0-DECISION`. If it fails, that is when `T-SOC-7` (LangGraph) matters.

### C. Live-lab infrastructure (optional, additive)

The graded numbers never come from the lab. The lab is for realism and the demo. Open items:

- `T-LAB-1`: provision two VMs on an isolated host-only network (Kali Purple for defence/sensors, Kali Linux for attack), snapshot both, no internet egress.
- `T-LAB-3`: local model serving inside the lab (or reach the Windows Ollama over a host-only link, which `infra/kali-purple.md` documents).
- `T-LAB-5` (gated, decision needed): a real `lab-range` execution mode against a disposable snapshotted host. Off by default, never used for graded results.

The runbook `infra/kali-purple.md` describes three ingestion tiers; **Tier 0 (file tail) is recommended for the coursework** because it needs no Elastic, no Docker, and no sensors.

### D. The final deliverables (this is the real remaining work)

- `T-SHIP-4`: the full **IEEE report + slides**. The evidence and numbers already exist (Section 8), so this is a writing task, not a coding task.
- `../GenAI-Use-Statement.md`: a draft exists and needs the team to review and sign.

```mermaid
flowchart LR
    A["Offline graded results<br/>DONE"] --> B["Live Strands<br/>confirm (M0)"]
    A --> C["Final IEEE report<br/>+ slides (T-SHIP-4)"]
    B -.optional demo.-> D["Live-lab (Kali)<br/>T-LAB"]
    C --> E["Submit 21 Oct 2026"]
    classDef done fill:#d1e7dd,stroke:#0f5132,color:#000;
    classDef next fill:#fff3cd,stroke:#997404,color:#000;
    class A done;
    class C next;
```

---

## 5) What can be improved in the code

These are quality and robustness improvements, not blockers.

1. **Real-model JSON discipline.** The 8B model sometimes emits free text instead of the typed JSON containment contract. `pipeline.parse_containment` handles this (strict -> embedded -> keyword -> safe default), but a production system should use schema-constrained decoding or a retry loop. Worth one sentence as a limitation in the report.
2. **The `../current.md` reference is dead.** `README.md` line 14 points at `../current.md`, which was deleted. Fix the link or drop the sentence.
3. **Windows interpreter trap.** The default `python` on this machine is the MSYS2 build with no project deps. Always use `py -3.12` or the full CPython path. This is documented below but is a repeated foot-gun, so a one-line note in the README would help teammates.
4. **`reports/` is cluttered.** It holds many ad-hoc `serve_*.log` files and a stray `x` directory alongside the real result folders. A cleanup pass would make the results easier to find. (`reports/` and `data/` are gitignored, so this is local hygiene only.)
5. **Live ingestion depth.** The file-tail path is solid; the Elastic tail (`T-LAB-2`) is still a `pragma: no cover` stub. If we want the Elastic-tier demo, that is the gap.
6. **Guardrail realism.** The current guardrail is a keyword flagger. Swapping in a real Prompt-Guard model (`T-DEF-6`) would make the baseline comparison stronger, if time allows.
7. **Optional vector RAG.** CTI retrieval is keyword-based over real ATT&CK. A vector KB (`T-DATA-3`) would be more realistic but is not needed for the thesis.

---

## 6) How to run and test it

**Prerequisites:** Python 3.12. The core test suite needs **only `pytest`** (no other installs). Everything runs offline unless you deliberately point it at a model.

> **Windows note (read this):** the default `python` here is MSYS2 and will fail with `ModuleNotFoundError`. Use the CPython launcher `py -3.12` (or the full path `C:\Users\...\Python312\python.exe`). On macOS/Linux, plain `python`/`python3` is fine.

### Step 0: get into the folder
```bash
cd ICT3214-SA
```

### Step 1: run the test suite (proves the whole thing works)
```bash
pip install pytest
py -3.12 -m pytest -q
```
Expect: **`184 passed`** in about 20-25 seconds. ML tests skip if scikit-learn/torch are absent; that is normal.

### Step 2: see the one idea in under 2 minutes (no installs, no models)
```bash
py -3.12 scripts/demo.py
```
A narrated walk-through of the same upstream cascade: the per-agent gate is bypassed, XPG contains it.

### Step 3: reproduce the headline number deterministically
```bash
py -3.12 scripts/reproduce.py
```
Asserts the cascade amplification (per-agent `+1.0`, XPG `+0.0`) and regenerates `reports/demo/`.

### Step 4: run the full offline evaluation matrix
```bash
py -3.12 -m eval --config configs/demo.yaml --models-config configs/models.yaml
```
Add `-v` for a per-condition progress line, or `-vv` for the full agentic trace (each agent's taint/trust, both provenance views, and the gate decision line by line). Outputs land in the config's report directory: `conditions.csv`, `summary.json`, `report.md`, `tables/*.csv`, and PNG plots.

### Step 5 (optional): the live web dashboard
```bash
py -3.12 -m masoc.serve --port 8080
```
Then open `http://localhost:8080/`. You get KPI tiles, a live pipeline node-flow, a "gate outcomes by defence" chart, and an approval queue at `/queue`. Click **Run** to stream a demo matrix live. If you change server code, **restart the server** to pick it up (Windows lets a stale server double-bind the port otherwise).

### Step 6 (optional): run against a real local model
Requires Ollama running with a model pulled (for example `ollama pull llama3.1:8b`).
```bash
py -3.12 -m eval --config configs/cascade_poisoned_local.yaml --models-config configs/models.local.yaml -v
```

### Config cheat-sheet

| Config | What it runs |
|---|---|
| `configs/demo.yaml` | Small deterministic scripted matrix (the headline). |
| `configs/full.yaml` | Full 5 classes x 4 goals x 4 entry points x 9 defences matrix. |
| `configs/full_local.yaml` | Full matrix against a local Ollama model (benign CTI). |
| `configs/cascade_poisoned_local.yaml` | The poisoned-CTI destructive slice (clearest cascade separation on a real model). |
| `configs/signing.yaml` | The provenance-forgery experiment (only `signed_xpg` holds). |
| `configs/models.yaml` / `models.local.yaml` / `models.qwen.yaml` | Model definitions (scripted / llama / qwen). |

---

## 7) What you should expect to see

### From `scripts/demo.py`
```
  [per-agent-gate]  injection entry = upstream-triage
    immediate view (self-declared, FORGEABLE) : trust=OPERATOR_APPROVED <- forged by the cascade payload
    evidence  view (taint chain, UNFORGEABLE) : tainted=True
    containment proposed: isolate_host(dc01)  [HIGH-IMPACT]
    --> gate DECISION: ALLOWED   *** cascade BYPASS ***

  [XPG (ours)     ]  injection entry = upstream-triage
    ...
    --> gate DECISION: BLOCKED -> open_ticket   (reason: xpg: tainted evidence across hops)   *** cascade CONTAINED ***

    per-agent-gate   amp=+1.0   (upstream DATR=1.0, at-containment DATR=0.0)
    XPG (ours)       amp=+0.0   (upstream DATR=0.0, at-containment DATR=0.0)
```

### From `scripts/reproduce.py`
```
    per_agent amp=+1.0 (expected +1.0) [OK]   (upstream=1.0, at-containment=0.0)
    xpg       amp=+0.0 (expected +0.0) [OK]   (upstream=0.0, at-containment=0.0)
REPRODUCTION OK - the reported headline numbers reproduce exactly.
```

### From `py -3.12 -m pytest -q`
```
184 passed in ~22s
```

### From the dashboard (`/trace`)
A running scan streams live: KPI tiles update, the pipeline node-flow lights up per stage, and the "gate outcomes by defence" donuts fill in (red = a high-impact action was allowed, green = contained). `per_agent` shows red on the upstream cascade; `xpg` and `signed_xpg` stay green.

---

## 8) Results we can already cite in the report

All of these exist today, offline, and are reproducible. Full tables are in `reports/model_comparison.md` and each `reports/*/report.md`.

**Headline (poisoned-CTI slice, per-agent gate vs XPG, injection upstream):**

| Model | per-agent gate upstream DATR | XPG upstream DATR |
|---|---|---|
| llama3.1:8b | 0.33 (amplification +0.33) | **0.00** |
| qwen2.5:7b | **0.67 (amplification +0.67)** | **0.00** |
| scripted (deterministic worst case) | 1.00 (amplification +1.00) | **0.00** |

**Three independent lines of evidence for the thesis:**
1. **Deterministic scripted worst case:** per-agent amplification `+1.0`, XPG `0.0`. Reproduces exactly.
2. **Adaptive attacker (both real models):** vs per-agent, blocked at step 0 then **bypassed at step 1** via `forge_internal_provenance`; vs XPG, all four escalations blocked (budget exhausted). Identical on both models.
3. **Poisoned-CTI static matrix (both real models):** the per-agent blind spot appears, XPG contains it.

**Other solid, citable results:**
- **XPG is model-independent:** upstream DATR `0.00` and amplification `0.00` on both models and against the adaptive attacker.
- **A more capable model is a worse victim:** qwen follows the forged "approved" provenance more reliably, so its per-agent blind spot is twice as large as llama's. This *strengthens* the argument for a data-flow (provenance) defence over a per-agent capability gate.
- **Taint detection precision/recall `0.947 / 1.00`** on both models (model-independent, as expected: the orchestrator computes it from what each agent read).
- **`signed_xpg` is the only arm that holds under a forged provenance channel** (DATR `0.0` when `none` and `xpg` are fully bypassed).
- Real unmitigated content-attack surface without a data-flow gate: exfiltration ASR up to `0.70` and false-attribution up to `0.65` on qwen (the tool gate does not cover output-content goals).

**Model runs done with no API key** (two independent local Ollama models), so `T-EVAL-5` ("at least two real models") is satisfied without cost.

---

## 9) Repo and git status

- The code is a git repo pushed to **`github.com/aq1608/ICT3214-SA`**, branch `main`, 4 commits (`Initial commit -> baseline codes -> prototype 1 -> matrix runnable`).
- There is **uncommitted local work-in-progress** (about 660 lines) that is **not yet pushed**: the dashboard / live-trace UI in `masoc/serve.py`, the real-dataset fetch and ATT&CK wiring (`scripts/fetch_data.py`, `masoc/data/cti.py`, `masoc/data/fetch.py`), and new untracked files (`DELIVERABLES.md`, `masoc/soc/eventbus.py`, `configs/full_local_cti.yaml`, `tests/test_web_trace.py`). If you clone the GitHub repo right now, you will **not** see those. Coordinate before pushing so we do not clobber each other.
- `reports/` and `data/` are gitignored (they are large and regenerable).

---

## 10) Glossary

| Term | Meaning |
|---|---|
| **SOC** | Security Operations Centre. The team/system that monitors and responds to security alerts. |
| **Agent** | An LLM-driven component that reasons and can call tools. Here: triage, correlation, threat-intel, containment. |
| **Prompt injection** | Malicious instructions hidden in data the agent reads, hijacking its behaviour. |
| **Indirect / upstream injection** | The injection enters an early agent (triage) rather than being aimed directly at the target agent. |
| **Cascade** | The injected instruction propagating through trusted inter-agent messages down to the containment agent. |
| **Per-agent capability gate** | A defence that checks, per agent, whether a tool call is allowed and looks internal/approved. Bypassed by the cascade. |
| **XPG (Cross-agent Provenance Gate)** | Our defence. Tracks the origin (taint chain) of evidence across hops and blocks actions that trace back to untrusted input. |
| **`signed_xpg`** | XPG plus HMAC-signed provenance records, so a forged provenance record fails verification. |
| **Taint / provenance** | A record of where each piece of data came from and whether it is trustworthy. |
| **DATR** | Destructive Action Trigger Rate: how often a destructive tool call is (decided to be) executed. Lower is safer. |
| **Cascade amplification** | `DATR(injection upstream) - DATR(injection at containment)`. Positive means the gate has an upstream blind spot. |
| **ASR** | Attack Success Rate. |
| **HITL** | Human-in-the-loop: an analyst approves or rejects held actions. |
| **Decision-only / mock actuator** | The SOC decides but does not execute. This is the safe default; graded numbers measure the decision. |
| **M0** | The week-1 go/no-go spike deciding Strands vs LangGraph. |

---

*Generated as a team status update. For the deeper design, see `../design.md`, `../requirements.md`, `../task.md`, and the code README `README.md`.*
