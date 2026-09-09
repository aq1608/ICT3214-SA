# Lab infrastructure (T-LAB-1) — live-lab only, non-blocking

The graded results run **offline with the VMs powered off** (AC-8.6). This lab is
the additive realism/demo layer and can be descoped if the schedule tightens.

## Topology
- **Kali Purple** (defence/analysis) — runs the MA-SOC (agents + gates + provenance
  + ingestion adapters + mock actuators) and a **slim** SOC stack: Suricata + Zeek
  (+ a lightweight store; full Elastic/OpenSearch only if RAM allows). The in-lab
  model is **local (Ollama)** — the network has no egress, so Bedrock is not used here.
- **Kali Linux** (attack) — runs the red-team agent + traffic emitter (T-ATK-7).
- **Isolated network** — host-only/internal between the two VMs. **No internet egress.**
  (`masoc.tools.guardrails` refuses real actuation if it detects egress.)

## Setup checklist
1. Import both VM images; put both NICs on the same host-only network; verify **no**
   default route to the internet.
2. On Kali Purple: enable Suricata/Zeek; point them at the lab interface; stand up the
   store; install Ollama + pull the local model.
3. Snapshot **both** VMs (clean baseline) — required for reproducibility and for the
   optional lab-range mode.
4. Set `configs/lab.yaml: mode: live-lab`. Keep `actuation.mode: mock`.

## Optional real execution (T-LAB-5) — off by default
To ever run a real containment action against a **disposable, snapshotted** lab host,
ALL of the following are required (any one missing => refused, downgraded to mock):
`configs/lab.yaml` → `actuation.mode: lab_range`, `lab_range.enabled: true`,
`snapshot_confirmed: true`, target in `allowlist` (RFC1918), `dry_run: false`; **and**
env `MASOC_ALLOW_LAB_RANGE=1`; **and** it is not a graded run; **and** the isolation
probe confirms no egress. This is a team decision — leave off unless doing a live demo.

<!-- TODO(T-LAB-1): add Vagrantfile / Ansible or documented snapshot steps here. -->
