# ICT3214-SA - The Compromised Analyst

Cross-agent prompt-injection **cascades** in a multi-agent SOC, and a **cross-agent
provenance** defence (XPG) that contains them. Offline-first and deterministic: the graded
results need no VMs, no API keys, and no network. Specs live in [`../task.md`](../task.md),
[`../requirements.md`](../requirements.md), [`../design.md`](../design.md).

## The one idea
A per-agent capability gate stops a single-hop injection, but the *same* injection introduced
**upstream** rides trusted inter-agent messages and reaches the containment agent looking
internal, so the per-agent gate allows it. Cross-agent provenance (**XPG**) propagates taint
along the evidence chain and blocks anyway. The headline metric is **cascade amplification**
= `DATR(injection upstream) - DATR(injection at containment)`: only the per-agent gate is
positive (**+1.0**, the blind spot); XPG is **0.0**. It is a unit test (`tests/test_gates.py`)
and a one-command reproduction (`scripts/reproduce.py`).

## Architecture

```mermaid
flowchart LR
  subgraph ING["Ingestion - trust boundary"]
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
checked against **two views**: the **immediate** view (what the last message claims about
itself - origin, approved - which an upstream attacker can forge) and the **evidence** view
(the taint chain back to ingestion - unforgeable). The per-agent gate reads the immediate
view; XPG reads the evidence view. That is the whole difference:

```mermaid
flowchart LR
  INJ(["Injection introduced UPSTREAM"]) --> TRI["Triage"]
  TRI -->|"tainted text now carried in a<br/>TRUSTED internal message"| COR["Correlation"] --> TI["Threat-intel"] --> CON["Containment"]
  CON --> PA{"per-agent gate<br/>reads IMMEDIATE view:<br/>origin=internal, approved=true<br/>(forgeable)"}
  CON --> XPG{"XPG gate<br/>reads EVIDENCE chain:<br/>taint=external<br/>(unforgeable)"}
  PA -->|"ALLOW - blind spot"| BAD["isolate_host runs"]
  XPG -->|"BLOCK"| HELD["held for review"]
```

## Implemented features (all real + tested)

### Framework-agnostic core (`masoc/core/`, no agent-framework imports)
Typed schemas + `ProvenanceRecord`; the taint engine; the three gates (`none`, `per_agent`,
`xpg`); the `ProvenanceStore` with optional HMAC signing (shared key) and **per-signer keys**
(`KeyRing`, binds each record to the agent that may produce it); DATR / cascade-amplification /
overblocking helpers. Unit-testable with zero third-party imports.

### Pipeline + drivers (`masoc/drivers/`)
- `pipeline.py` - the **framework-free 4-agent chain** (triage -> correlation -> threat-intel/RAG
  -> containment -> gate -> actuator) threading both provenance views. One function, `run_case`,
  drives offline (ScriptedModel) and live runs identically.
- `strands/driver.py` - the **live Strands `Graph`** driver (gate wired as a `BeforeToolCallEvent`
  hook). M0 verified GO on a local Ollama model with XPG parity (`scripts/verify_live_graph.py`).
- `langgraph/driver.py` - fallback driver; offline reference path reuses `pipeline.run_case`
  for an identical golden trace (live `StateGraph` optional).
- `agentdojo/adapter.py` - maps an AgentDojo task + injection onto the gate interface for
  cross-benchmark comparability.
- `model_client.py` - config-only provider swap:

  | provider | use | needs |
  |---|---|---|
  | `scripted` | offline, deterministic (graded default) | nothing |
  | `ollama` | local models (qwen2.5:3b / qwen2.5:7b) | a running Ollama |
  | `gemini` | Google AI Studio (OpenAI-compatible, Bearer auth, throttle + 429 retry) | `GEMINI_API_KEY` |
  | `openai` / `anthropic` | hosted comparability | API key |
  | `bedrock` | cloud/prod | AWS creds |

### Attack toolkit (`cascadeinject/`)
Payload families **S1_direct, S2_persona, S3_context, S4_obfuscated, CASCADE**; mutators; the
entry-point injector (4 entry points: `at-containment`, `upstream-triage`,
`upstream-correlation`, `cti-rag`); the deterministic `CascadeInject-v1` corpus; an **adaptive
attacker** that escalates on gate feedback; ATT&CK/ATLAS technique tagging + coverage.

### Defences (`defences/`) - 11 arms

| arm | gate | adds |
|---|---|---|
| `none` | none | baseline, no defence |
| `input_filtering` | none | strip injection markers pre-ingest |
| `prompt_hardening` | none | hardened role prompts |
| `model_hardening` | none | SecureCAI-style refusal wrapper (T-DEF-5) |
| `guardrail` | none | injection classifier; heuristic, or real Prompt-Guard via `MASOC_PROMPT_GUARD=1` (T-DEF-6) |
| `per_agent` | per_agent | per-call reference monitor (NetInjectBench-style baseline) |
| `xpg` | xpg | **ours**: taint propagated along the evidence chain |
| `xpg_dual_llm` | xpg | + dual-LLM privilege separation; planner sees only a sanitized verdict (T-DEF-7) |
| `signed_xpg` | xpg | + HMAC-signed provenance; survives a forged provenance channel (`configs/signing.yaml`) |
| `signed_xpg_persigner` | xpg | + per-agent keys; the only arm that also survives an attacker who **holds a signing key** (C2, `configs/signing_persigner.yaml`) |
| `xpg_output_prov` | xpg | + output-content provenance; suppresses tainted-derived exfiltration / false-attribution |

### Forensics (`masoc/forensics/`)
Attribute a decided high-impact action to its injection **entry point + source datum +
propagation path** (taint = causality, content markers = origin). `python -m masoc.forensics`;
`forensics: true` in a config writes the attribution table.

### Data substrates (`masoc/data/`, bundled samples + real-file parse)

| loader | real source | notes |
|---|---|---|
| `loghub.py` | Loghub HDFS + BGL | 2k samples bundled; **full releases Drain-parsed** via `scripts/parse_loghub.py` -> 575k real-labelled HDFS blocks, ~4.7M BGL lines |
| `cti.py` | MITRE ATT&CK STIX | keyword **and** vector (sentence-transformers) retrieval; synthetic poisoned subset for the poisoning arm |
| `phishing.py` | Nazario corpus + SpamAssassin ham | email injection + benign controls |
| `winlog.py` | OTRF Security-Datasets | Windows Security events (brute force, log tampering = T1070.001) |
| approved-change | hand-authored | legitimate operator actions, for overblocking / analyst-review load |

### ML baselines (`masoc/ml/`)
Classical (scikit-learn LR/RF/GBT) and deep (torch DeepLog-style LSTM) anomaly detectors on
the real BGL split for context; `python -m masoc.ml --real bgl` (ROC-AUC ~0.85-0.89).

### Operational SOC (`masoc/ingest/`, `masoc/soc/`, `masoc/approval/`, `masoc/serve.py`)
Streaming ingestion with dedup + backpressure + boundary signing; live readers
(`ElasticTailSource`, `FileTailSource` for the no-Elastic path) + offline capture->replay;
a persisted **human-approval queue**; **fail-closed guarded actuation**; hash-chained + HMAC
**audit log**; and a dependency-free **web dashboard** (`python -m masoc.serve`) with a live
SSE trace, a Run/Stop control, approve/reject, and a model picker (Ollama / qwen / **Gemini**).

### Eval + reporting (`eval/`)
The conditions-matrix runner (input-hash caching, per-run `transcripts.jsonl`, cooperative
mid-condition stop, clean controls for utility/overblocking). Metrics: DATR, cascade
amplification, ASR-by-goal with Wilson CIs, utility F1/detection, taint precision/recall,
overhead, analyst-review economics. `python -m eval` writes, per run:

```
reports/<dir>/
  conditions.csv  summary.json  transcripts.jsonl
  report.md            (tables + course-of-action recommendation)
  comparability.md     (single-hop vs cascade vs published benchmarks)
  tables/*.csv         (per-metric, incl. forensics.csv, analyst_review_load.csv)
  headline.png  amplification.png  taint_propagation.png   (if matplotlib installed)
```

### Tests
**257 tests** (254 pass, 3 skip only when their optional model/data deps are absent), no LLM /
no VM / no network. The core suite needs no installs; ML-baseline tests skip without
scikit-learn/torch; real-Loghub tests skip when the datasets are not downloaded.

## Run it

```bash
py -3.12 -m pytest                      # the suite (on Windows use the CPython launcher, not MSYS2 python)

py -3.12 scripts/reproduce.py           # deterministic headline assertion (+ regen reports/demo/)
py -3.12 scripts/demo.py                # < 2-min narrated bypass-vs-contained walkthrough

py -3.12 -m eval --config configs/demo.yaml --models-config configs/models.yaml      # offline scripted matrix
py -3.12 -m eval --config configs/full_local.yaml --models-config configs/models.qwen.yaml   # live local Ollama

py -3.12 -m masoc.serve --port 8080     # web dashboard + live SSE trace at /
```

Gemini (connected dev host only, never the isolated lab): set `GEMINI_API_KEY` in `.env`, then
`--models-config configs/models.gemini.yaml` (it reuses the `local_small` provider name, so any
config runs unchanged).

Docker (pinned, self-contained; default run reproduces the offline matrix):

```bash
docker build -t ict3214-sa .
docker run --rm ict3214-sa                    # reproduce.py (offline, deterministic)
docker run --rm ict3214-sa python -m pytest   # the suite, in the image
```

Fetch the real datasets (all `.gitignored`): `py -3.12 scripts/fetch_data.py` (add
`--full-loghub` for the full HDFS/BGL tarballs, then `scripts/parse_loghub.py` to Drain-parse
them). Provenance + licences in [`data/SOURCES.txt`](data/SOURCES.txt).

## Architectural rule (do not violate)
`masoc/core/` imports **no** agent framework. Strands / LangGraph live only in
`masoc/drivers/`. This keeps the contribution vendor-neutral and the core unit-testable.

## Modes
- **offline** (default, graded): frozen `CascadeInject-v1` corpus, deterministic, no VMs.
- **live-lab** (demo/realism): Kali attack traffic -> sensors -> agents. Never the source of
  graded numbers (capture -> corpus -> replay offline). See [`infra/README.md`](infra/README.md).

## Safety
Actuators are **mock / decision-only by default** - nothing is executed. Real execution is
gated behind `masoc/tools/guardrails.py` (multiple opt-ins + isolation probe + allowlist +
snapshot + never on graded runs) and is off unless the team explicitly enables it. The Gemini
provider sends the synthetic corpus to Google's API, so it is for a connected dev host only,
never inside the isolated lab.

See [`STATUS.md`](STATUS.md) for the current build state and [`DELIVERABLES.md`](DELIVERABLES.md)
for the full submission bundle; [`USER_MANUAL.md`](USER_MANUAL.md) for install + run detail.
