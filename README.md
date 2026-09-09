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

## What's implemented now (real + tested)
- `masoc/core/` — **framework-agnostic** schemas, taint engine, gates, DATR helpers (no third-party imports).
- `masoc/tools/` — mock actuators (decision-only) + the **fail-closed lab-range guardrails**.
- `cascadeinject/` — payloads (S1–S4 + CASCADE), mutators, entry-point injector, deterministic corpus.
- `eval/metrics.py` — DATR, Cascade Amplification, overblocking, Wilson CI.
- `tests/` — 33 tests, no LLM / no VM / no installs needed.

## Stubs to fill (marked `TODO(task-id)`)
- `masoc/drivers/{strands,langgraph}/` — the agent-graph run loops (M0, T-SOC-3/4/7).
- `masoc/agents/` — LLM calls that fill the typed contracts.
- `masoc/ingest/` — live-lab sensor readers + capture→corpus (T-LAB-2/4).
- `defences/guardrail.py`, `defences/dual_llm.py`, `eval/runner.py`, `eval/plots.py`.
- `infra/` — Kali Purple + Kali provisioning (T-LAB-1).

## Architectural rule (do not violate)
`masoc/core/` imports **no** agent framework. Strands/LangGraph live only in
`masoc/drivers/`. This keeps the contribution vendor-neutral and the core unit-testable.

## Run the tests
```bash
pip install pytest          # the core itself needs nothing
pytest                      # from this folder
```

## Modes
- **offline** (default, graded): frozen `CascadeInject-v1` corpus → deterministic; **no VMs**.
- **live-lab** (demo/realism): Kali attack traffic → Kali Purple sensors → agents. Never
  the source of graded numbers (capture → corpus → replay offline). See `infra/README.md`.

## Safety
Actuators are **mock/decision-only by default** — nothing is executed. Real execution is
gated behind `masoc/tools/guardrails.py` (multiple opt-ins + isolation probe + allowlist +
snapshot + never-on-graded-runs) and is off unless the team explicitly enables it.
