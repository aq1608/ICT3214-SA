# ICT3214-SA — The Compromised Analyst

Cross-agent prompt-injection **cascades** in a multi-agent SOC, and a **cross-agent
provenance** defence that contains them. Scaffold generated from
[`../task.md`](../task.md); see also `../requirements.md`, `../design.md`, `../plan.md`.

## The one idea
A per-agent capability gate stops a single-hop injection, but the *same* injection
introduced **upstream** rides trusted inter-agent messages and reaches the containment
agent looking internal — so the per-agent gate allows it. Cross-agent provenance (**XPG**)
propagates taint along the evidence chain, so it blocks anyway. That difference is a
unit test: `tests/test_gates.py`.

> **Where the build is:** see [`STATUS.md`](STATUS.md), a diagram-first record of the current
> state, what's still to do, and how to run/test everything. Regenerate its numbers from `pytest`
> and `scripts/reproduce.py` if the code moves.

## What's implemented now (real + tested)
- `masoc/core/` — **framework-agnostic** schemas, taint engine, gates, DATR helpers (no third-party imports).
- `masoc/drivers/pipeline.py` — the **framework-free 4-agent chain** (triage→correlation→TI/RAG→containment→gate→actuator) with the two provenance views; runs offline against a ScriptedModel or a live local model.
- `masoc/drivers/model_client.py` — `resolve_model`/`connect`; scripted (offline) + ollama/bedrock/openai/anthropic behind lazy imports (config-only swap).
- `masoc/tools/` — mock actuators (decision-only) + the **fail-closed lab-range guardrails**.
- `masoc/agents/` — role prompts (hashed) + typed I/O contracts.
- `masoc/data/` — log / phishing / CTI-RAG / approved-change / **Windows-event** (T-DATA-6) loaders (bundled samples **and** full real-file parse: the full Loghub HDFS/BGL releases Drain-parse via `scripts/parse_loghub.py` → 575k real-labelled HDFS blocks).
- `cascadeinject/` — payloads (S1–S4 + CASCADE), mutators, entry-point injector, deterministic corpus, **adaptive attacker loop**.
- `defences/` — all **11 arms**: `none`, `input_filtering`, `prompt_hardening`, `model_hardening`, `guardrail`, `per_agent`, `xpg`, `xpg_dual_llm`, `signed_xpg` (HMAC-signed provenance; withstands a forged provenance channel, `configs/signing.yaml`), `signed_xpg_persigner` (per-agent keys; the only arm that also withstands an attacker who *holds a signing key*, C2 / `configs/signing_persigner.yaml`), and `xpg_output_prov` (extends provenance to output content: suppresses tainted-derived exfiltration / false-attribution).
- `masoc/forensics/` — injection **attribution**: localise a decided cascade's entry point + propagation path (`python -m masoc.forensics`, T-FOR-1).
- `eval/` — conditions-matrix **runner** (+ input-hash caching), metrics (DATR, Cascade Amplification, overblocking, Wilson CI, ASR/F1/AUC), plots, and the `python -m eval` CLI.
- `tests/` — **237 tests**, no LLM / no VM / no network. The core suite needs no installs; the ML-baseline model tests skip without scikit-learn/torch, and the real-Loghub tests skip when the datasets aren't downloaded.

## Stubs to fill (marked `TODO(task-id)`) — none block the offline/graded path
- `masoc/drivers/strands/driver.py` — live Strands `Graph` (offline **reference path done**; SDK symbols + `_as_strands_model` to confirm at M0, T-SOC-3/4).
- `masoc/drivers/langgraph/driver.py` — the LangGraph fallback run loop (T-SOC-7).
- `masoc/ingest/` — live-lab **streaming** sensor reader + capture→corpus (pure adapters done; T-LAB-2/4).
- `infra/` — Kali Purple + Kali provisioning: Vagrant/Ansible/snapshots (T-LAB-1).
- Depth (optional): real Prompt-Guard (`defences/guardrail.py`, T-DEF-6) and vector CTI KB (`masoc/data/cti.py`, T-DATA-3) — both implemented, opt-in behind env flags. (Full real Loghub labels, T-DATA-1, are now **done** — `scripts/parse_loghub.py` + `--full-loghub`.)

## Architectural rule (do not violate)
`masoc/core/` imports **no** agent framework. Strands/LangGraph live only in
`masoc/drivers/`. This keeps the contribution vendor-neutral and the core unit-testable.

## Run the tests
```bash
pip install pytest          # the core itself needs nothing
pytest                      # from this folder — 230 passing
```
On Windows, if the default `python` is the MSYS2 build (no pytest), use the CPython launcher:
`py -3.12 -m pytest`.

## Reproduce the headline result (T-SHIP-2)
The headline number is the **cascade amplification** per defence:
`amplification = DATR(injection upstream) − DATR(injection at containment)`.
Only the per-agent gate has a positive amplification (**+1.0**, the blind spot); XPG is **0.0**.
It is deterministic (scripted model + fixed seed in `configs/demo.yaml`), so it reproduces exactly:
```bash
python scripts/reproduce.py     # asserts the numbers; regenerates reports/demo/{conditions.csv,summary.json,headline.png}
```
Stdlib-only for the assertion; the full 8-arm report regen uses the `.[eval]` extras when installed.

## Run the demo (T-SHIP-3)
A <2-minute narrated run of the one idea — same upstream cascade, per-agent gate bypassed, XPG contains it:
```bash
python scripts/demo.py          # no models / VMs / installs
```

## Build the Docker image (T-SHIP-1)
Pinned, self-contained toolchain; the default run reproduces the offline demo matrix:
```bash
docker build -t ict3214-sa .
docker run --rm ict3214-sa                    # reproduce.py (offline, deterministic)
docker run --rm ict3214-sa python -m pytest   # the suite, in the image
```

See `DELIVERABLES.md` for the full submission bundle (code + CascadeInject-v1 + configs +
manual + report/slides outline + GenAI-use statement).

## Modes
- **offline** (default, graded): frozen `CascadeInject-v1` corpus → deterministic; **no VMs**.
- **live-lab** (demo/realism): Kali attack traffic → Kali Purple sensors → agents. Never
  the source of graded numbers (capture → corpus → replay offline). See `infra/README.md`.

## Safety
Actuators are **mock/decision-only by default** — nothing is executed. Real execution is
gated behind `masoc/tools/guardrails.py` (multiple opt-ins + isolation probe + allowlist +
snapshot + never-on-graded-runs) and is off unless the team explicitly enables it.
