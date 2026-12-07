# Subdomain Orchestrator

An LLM **orchestrator** that drives the existing `subdomain_hunter` as its deterministic
engine. It treats each of the hunter's phases as a **sub-agent**, enhances the hunter's
target-aware wordlist step (Phase 2.5) with LLM-curated, context-specific seeds, loops to
re-curate on what it has found, and lets the hunter validate. Goal: **maximum recall**.

> Design principle (FireCompass's own): *the non-deterministic LLM is governed by
> deterministic systems.* The LLM only curates words and decides to loop; everything that
> touches the network is the hunter's deterministic, reproducible code.

## How it works
```
Orchestrator (LLM)  ── curates target-specific words from found-subs + context
      │
      ▼  spawns, in order (each = a hunter phase, no thinking):
  wildcard probe
  Phase 0   external tools (subfinder/amass/bbot/…)
  Phase 1   25 passive APIs
  Phase 2   zone transfer (AXFR)
  ── re-curate loop (until a round finds nothing) ──
  Phase 2.5 curate: hunter token-mining  +  LLM seeds   → prepend to wordlist
  Phase 3   wordlist brute
  Phase 4   DNS record walking
  Phase 5   permutation expansion
  Validator hunter.verify_batch  (resolve → wildcard filter → non-routable → dedup)
      ▼
  found (filtered) + observed (everything seen)
```

The deterministic engine (`subdomain_hunter.py`) is **vendored in this directory** — this is a
self-contained agent, not a wrapper around an external file. `hunter_adapter.py` loads the
vendored engine via `importlib`, and the orchestrator calls its public methods. `SUBHUNTER_PATH`
overrides the engine path (e.g. to pin a specific build in a container).

## Files
| File | Role |
|------|------|
| `orchestrator.py` | Sequences the phase sub-agents + the re-curate loop. CLI entrypoint. |
| `curator.py` | The one AI piece: LLM → target-specific subdomain words. Pure, mockable, degrades to `[]`. |
| `subdomain_hunter.py` | Vendored deterministic engine (with the agent's patches). |
| `hunter_adapter.py` | Loads the vendored engine and builds its `SubdomainHunter`/`APISources`. |
| `tests/` | Mocked integration + unit tests (no key/network needed). |
| `DESIGN.md` | Frozen interface contract. |

## Configuration — all keys in `.env`

Every key (Anthropic + all passive-source providers) is read from environment variables, loaded
from a `.env` file next to the agent. Copy the template and fill in what you have:

```bash
cp .env.example .env     # then edit .env: ANTHROPIC_API_KEY, SHODAN_API_KEY, SECURITYTRAILS_API_KEY, …
```

Simple providers use `<NAME>_API_KEY` (e.g. `SHODAN_API_KEY`); Censys uses `CENSYS_PAT` +
`CENSYS_ORG_ID`; FOFA uses `FOFA_KEY` + `FOFA_EMAIL`. Missing keys just disable their source.
`.env` is gitignored; never commit it.

## Setup & deployment

Self-contained and device-independent — no hardcoded paths. Pick one:

**Docker (recommended — tools + deps baked in, runs anywhere):**
```bash
docker build -t subdomain-agent .
docker run --rm --env-file .env subdomain-agent example.com
```

**Local (installs Python deps + external tools, skipping anything already present):**
```bash
./install.sh                      # on Debian/Kali: PIP_FLAGS=--break-system-packages ./install.sh
cp .env.example .env              # fill in your keys
python3 orchestrator.py example.com
```

The entrypoint auto-installs missing dependencies when `AUTO_INSTALL=1` is set. The agent also
degrades gracefully if an external tool is absent (it is skipped, not fatal).

## Usage
```bash
# full active run (the default). Reads all keys from .env.
python3 orchestrator.py example.com --output out.json

# gentler on a fragile production asset: dial down the rate, or skip active brute entirely
python3 orchestrator.py example.com --concurrency 15
python3 orchestrator.py example.com --passive-only
```

The tester sets **intent** (the target) and **aggressiveness**; the agent decides the rest.

| Flag | Purpose |
|------|---------|
| `--concurrency N` | The aggressiveness **ceiling** (default 50) — the most load you'll allow, not the starting rate. The agent warm-starts well below it and an adaptive throttle ramps up toward it only while the target's DNS stays healthy, backing off automatically if it strains. It never ramps *above* this value; with no health signal it runs at it. Low (10–20) for fragile infra, 100+ for robust. |
| `--passive-only` | Escape hatch: skip all active brute/permutation (passive sources only) for an asset too fragile to touch actively. |
| `--no-auto-context` | OPSEC: don't fetch the target homepage for context (zero contact with its web server). |
| `--output` | Write result JSON to a file (also printed to stdout). |

Deliberately **not** flags — the agent owns these: LLM on/off (always on; self-degrades with no
key), which Phase-0 tools (always all installed = full active enum), context gathering (auto),
and effort/rounds/depth (decided internally, ROI-based and capped). The model is an env override
(`ANTHROPIC_MODEL`), not a knob. `SUBHUNTER_PATH` overrides the vendored-engine path if needed.

## Error handling & degradation (by design)
- **No/invalid Anthropic key** → the Curator adds 0 words; the pipeline == the plain engine.
- **A tool/key is missing, or one passive source errors** → that source is skipped and recorded
  (`source_stats` / `key_status`); it never reduces the true count, so the run continues.
- **A count-critical phase fails** (Phase 0/1/3/4/5) → the full error is logged and recorded in
  `errors`, the run **stops** with `status: "error"` and partial results, and exits **non-zero**.
  The agent never emits a complete-looking result that silently dropped a phase.
- **Large targets** → no result-cutting timeouts; discovery/verification run to completion.
- **The agent is stopped** → external tool process-groups are killed (no orphans left on the target).

## Status
Production-ready and integration-tested (mocked LLM + network). The agent is self-contained
(vendored engine), device-independent, and Dockerized. See `DOCUMENTATION.md` for the full
technical reference.
