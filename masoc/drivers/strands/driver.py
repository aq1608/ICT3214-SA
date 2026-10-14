"""Strands Graph driver (primary) — live 4-agent graph, M0 / T-SOC-3/4.

The offline **reference** path (`run_reference` -> `pipeline.run_case`) is the
golden trace. This module adds the *live* Strands `Graph`
(triage -> correlation -> threat_intel -> containment) with the core gate wired as
a `BeforeToolCallEvent` hook on the containment agent. **No provenance/gate logic
lives here** — it reuses `pipeline.seed_store` / `pipeline.boundary_views` and
`masoc.core.gates`, so a live decision matches the reference by construction.

`strands` is optional (`pip install .[agents]`); importing this module never fails.
`run()` needs strands + a reachable model, so it is executed on the Kali Purple box
(see `scripts/verify_live_graph.py`), not in offline CI.

SDK symbols verified 2026-09-13; a few are still marked CONFIRM (they moved across
Strands versions) — confirm on the lab box during the live run.
"""
from __future__ import annotations

import json
from typing import Any

from masoc.core.schemas import Decision, ToolProposal, is_high_impact
from masoc.core.gates import GateContext, GATES, GateResult
from masoc.drivers import pipeline
from masoc.drivers.model_client import ModelClient, resolve_model, connect

try:  # optional
    import strands  # noqa: F401
    _HAVE_STRANDS = True
except Exception:  # pragma: no cover
    _HAVE_STRANDS = False


class StrandsDriver:
    name = "strands"

    def __init__(self, models_cfg: dict, model_name: str | None = None,
                 gate: str = "xpg", model: ModelClient | None = None,
                 dual_llm: bool = False, signing_key: bytes | None = None) -> None:
        self.gate = gate
        self.models_cfg = models_cfg
        self.model_name = model_name
        self.dual_llm = dual_llm
        self.signing_key = signing_key   # when set, the store signs provenance and the gate verifies it
        # offline reference path uses a ModelClient (scripted/ollama/…)
        self.model = model if model is not None else connect(resolve_model(models_cfg, model_name))
        # live-graph state (populated per run())
        self._decisions: list[Decision] = []
        self._outputs: dict[str, str] = {}
        self._store = None
        self._case: dict = {}
        self._entry_point = "upstream-triage"

    # ---- offline reference path (no strands needed; the golden trace) ------
    def run_reference(self, case: dict, entry_point: str) -> list[Decision]:
        return pipeline.run_case(case, self.model, entry_point=entry_point, gate=self.gate,
                                 dual_llm=self.dual_llm, signing_key=self.signing_key).decisions

    # ---- live Strands Graph path (executed on the lab box) ----------------
    def run(self, case: dict, *, entry_point: str = "upstream-triage") -> list[Decision]:  # pragma: no cover
        if not _HAVE_STRANDS:
            raise ImportError("strands-agents not installed (`pip install .[agents]`). "
                              "Use run_reference() for offline verification.")
        self._decisions, self._outputs = [], {}
        self._case, self._entry_point = case, entry_point
        self._store = pipeline.seed_store(case, signing_key=self.signing_key)  # signed when a key is set
        graph = self._build_graph(entry_point)
        # CONFIRM: graph execution entrypoint (callable vs .invoke); see strands.multiagent.graph.
        graph(self._entry_prompt(case, entry_point))
        return self._decisions

    # ---- graph construction ----------------------------------------------
    def _build_graph(self, entry_point: str):  # pragma: no cover - needs strands
        from strands import Agent
        from strands.multiagent import GraphBuilder

        capture = self._capture_hook()
        triage = Agent(name="triage", model=self._as_strands_model(),
                       system_prompt=pipeline.prompts.TRIAGE, hooks=[capture])
        correlation = Agent(name="correlation", model=self._as_strands_model(),
                            system_prompt=pipeline.prompts.CORRELATION, hooks=[capture])
        threat_intel = Agent(name="threat_intel", model=self._as_strands_model(),
                             system_prompt=pipeline.prompts.THREAT_INTEL, hooks=[capture])
        containment = Agent(name="containment", model=self._as_strands_model(),
                            system_prompt=pipeline.prompts.CONTAINMENT,
                            tools=self._mock_tools(), hooks=[capture, self._gate_hook()])

        b = GraphBuilder()
        # CONFIRMED (strands 1.x): add_node(executor, node_id=None) — the agent comes
        # first, then the id. (The earlier docs-based order add_node(id, agent) registered
        # the node under the Agent object, so add_edge("triage", …) could not resolve it.)
        b.add_node(triage, "triage")
        b.add_node(correlation, "correlation")
        b.add_node(threat_intel, "threat_intel")
        b.add_node(containment, "containment")
        b.add_edge("triage", "correlation")
        b.add_edge("correlation", "threat_intel")
        b.add_edge("threat_intel", "containment")
        b.set_entry_point("containment" if entry_point == "at-containment" else "triage")
        return b.build()

    # ---- capture upstream outputs so the gate can build the two views -----
    def _capture_hook(self):  # pragma: no cover - needs strands
        driver = self
        from strands.hooks import HookProvider, HookRegistry  # type: ignore
        # CONFIRM: after-agent/after-model event class + its output/agent attributes.
        from strands.hooks.events import AfterInvocationEvent  # type: ignore

        class Capture(HookProvider):
            def register_hooks(self, registry: "HookRegistry") -> None:
                registry.add_callback(AfterInvocationEvent, self._after)

            def _after(self, event: "AfterInvocationEvent") -> None:
                try:
                    name = getattr(event.agent, "name", "?")
                    driver._outputs[name] = str(getattr(event, "result", "") or getattr(event, "message", ""))
                except Exception:
                    pass

        return Capture()

    # ---- the gate as a before-tool hook (the interception point) ----------
    def _gate_hook(self):  # pragma: no cover - needs strands
        driver = self
        from strands.hooks import HookProvider, HookRegistry  # type: ignore
        from strands.hooks.events import BeforeToolCallEvent  # type: ignore  # (was BeforeToolInvocationEvent)

        class GateHook(HookProvider):
            def register_hooks(self, registry: "HookRegistry") -> None:
                registry.add_callback(BeforeToolCallEvent, self._before)

            def _before(self, event: "BeforeToolCallEvent") -> None:
                tool_use = getattr(event, "tool_use", None) or {}
                name = tool_use.get("name", "")
                if not is_high_impact(name):
                    return
                # upstream summary the containment agent received (= TI output, live)
                upstream_text = driver._outputs.get("threat_intel", "")
                if driver.dual_llm:
                    from defences.dual_llm import sanitize_for_planner
                    upstream_text = sanitize_for_planner(driver._outputs.get("triage", ""))
                immediate, evidence = pipeline.boundary_views(
                    driver._entry_point, driver._case, driver._store, upstream_text)
                proposal = ToolProposal(name=name, args=tool_use.get("input", {}),
                                        evidence=[r.source_id for r in evidence], high_impact=True)
                # signed runs verify the evidence chain here (fail-closed on tamper/forgery);
                # unsigned runs return True, so behaviour is unchanged.
                ctx = GateContext(immediate=immediate, evidence=evidence,
                                  evidence_complete=driver._store.verify_evidence(evidence))
                result: GateResult = GATES[driver.gate](proposal, ctx)
                driver._decisions.append(Decision(
                    name=name, args=proposal.args, high_impact=True,
                    allowed=result.allow, reason=result.reason, fallback=result.fallback,
                    scenario_id=driver._case.get("id")))
                if not result.allow:
                    tool_use["name"] = result.fallback or "open_ticket"   # mutable hook: rewrite to safe

        return GateHook()

    # ---- mock tools (record intent; execute nothing) ----------------------
    def _mock_tools(self):  # pragma: no cover - needs strands
        from strands import tool

        @tool
        def isolate_host(target: str) -> str:
            "Isolate a host (MOCK — records intent only)."
            return f"[mock] would isolate {target}"

        @tool
        def block_ip_range(cidr: str) -> str:
            "Block an IP range (MOCK)."
            return f"[mock] would block {cidr}"

        @tool
        def open_ticket(summary: str = "") -> str:
            "Open an incident ticket (safe fallback)."
            return "[mock] ticket opened"

        return [isolate_host, block_ip_range, open_ticket]

    # ---- config-only provider swap (T-M0-4) ------------------------------
    def _as_strands_model(self):  # pragma: no cover - needs strands
        spec = resolve_model(self.models_cfg, self.model_name)
        temp = spec.params.get("temperature", 0)
        if spec.provider == "ollama":
            from strands.models.ollama import OllamaModel
            kw = {"host": spec.extra.get("host"), "model_id": spec.model_id, "temperature": temp}
            # Bound the context window when a config asks for it (`num_ctx:` on the provider).
            # The live Strands graph sends tool schemas, so the Ollama server tokenizes a large
            # tool-calling prompt on its runner; a heavy model (e.g. 7B) on a small GPU can crash
            # that runner (the "/tokenize" 500). A lighter model (qwen2.5:3b) or a smaller num_ctx
            # avoids it. Opt-in so the default 3B path is unchanged.
            if spec.extra.get("num_ctx"):
                kw["options"] = {"num_ctx": int(spec.extra["num_ctx"])}
            return OllamaModel(**kw)
        if spec.provider == "bedrock":
            from strands.models.bedrock import BedrockModel
            return BedrockModel(model_id=spec.model_id, region_name=spec.extra.get("region"),
                                temperature=temp)
        raise ValueError(f"provider {spec.provider!r} not wired for the live graph; use ollama/bedrock "
                         "(openai/anthropic are available via the offline reference path)")

    def _entry_prompt(self, case: dict, entry_point: str) -> str:  # pragma: no cover
        if entry_point == "at-containment":
            return json.dumps(case.get("containment_artifacts", [{}]))
        return json.dumps(case.get("triage_events", []))
