# Subdomain Orchestrator — Design Contract

LLM orchestrator over a **vendored** deterministic engine (`subdomain_hunter.py`, shipped in
this directory). This is a self-contained agent — the engine lives in-tree with the agent's
patches, not as an external dependency. The orchestrator spawns the engine's phases as
sub-agents, enhances **Phase 2.5** (target-aware wordlist) with LLM-curated seeds, loops, and
lets the engine validate.

**Engine ownership:** the engine is vendored here and carries the agent's patches (censys
Platform API, redhuntlabs retirement, tool-group cleanup). The orchestrator drives its public
methods. If the LLM is unavailable, the pipeline degrades to the engine's own behavior.

## Modules
| File | Owner | Responsibility |
|------|-------|----------------|
| `hunter_adapter.py` | lead | Load the vendored engine (`subdomain_hunter.py`, via importlib) and build a configured `SubdomainHunter` + `APISources`. |
| `subdomain_hunter.py` | vendored | The deterministic enumeration engine (vendored in-tree with the agent's patches). |
| `curator.py` | curator-agent | LLM seed generator (the one AI piece). Pure, mockable, degrades to `[]`. |
| `orchestrator.py` | lead | Sequence phases as sub-agents + the recurse/recurate loop. |
| `tests/` | test-agent | Unit tests with the LLM + network mocked. |

## Interface contracts (FROZEN — build to these exactly)

### curator.py
```python
class Curator:
    def __init__(self, model: str = "claude-sonnet-4-6", api_key: str | None = None,
                 max_tokens: int = 1024) -> None: ...

    def generate(self, root: str, found_subs: list[str], context: str = "",
                 n: int = 200) -> list[str]:
        """Return up to `n` target-specific subdomain WORDS (labels/permutation seeds)
        for `root`, derived by the LLM from the already-discovered `found_subs` plus any
        `context` (homepage text / brand / tech). Words only — no dots, no the root domain.

        Rules:
          - Return lowercase DNS labels matching ^[a-z0-9][a-z0-9-]{0,62}$ ; dedup; <= n.
          - Never raise. On ANY error (no key, API error, bad output) return [] so the
            hunter still runs on its own wordlist. Log the reason to stderr.
          - Deterministic post-processing: strip, lowercase, filter invalid, dedup, cap n.
        """
```
`generate` is SYNC (the orchestrator calls it between async phases, via run_in_executor if
needed). It must be fully unit-testable by monkeypatching its internal `_call_llm` method.

Expose a seam for tests:
```python
    def _call_llm(self, prompt: str) -> str:   # returns raw model text; the ONLY network call
```

### orchestrator.py
```python
class Orchestrator:
    def __init__(self, root: str, keys: dict, *, curator: "Curator | None" = None,
                 max_depth: int = 4, concurrency: int = 100, wordlist: list[str] | None = None,
                 context: str = "", curate_n: int = 200, logger=None, **hunter_kwargs): ...

    # Each phase = one sub-agent. Each calls the hunter's existing methods ONLY.
    async def phase0(self): ...   # run_external_tools  -> record_observed + verify_batch
    async def phase1(self, session): ...  # APISources.run_all -> record_observed + verify_batch
    async def phase2(self): ...   # zone_transfer_sync -> verify_batch
    def  curate(self) -> int: ... # Curator.generate(found) -> prepend into hunter.wordlist; returns #added
    async def phase3(self): ...   # hunter.brute_force(root, wordlist)
    async def phase4(self): ...   # hunter.dns_walk over found -> verify_batch
    async def phase5(self): ...   # permutations_of + per-sub APIs + deep brute, depth loop
    async def validate(self, cands): ...  # hunter.verify_batch (explicit gate wrapper)

    async def run(self) -> dict:
        """Full pipeline: wildcard probe -> P0 -> P1 -> P2 -> curate -> P2.5/P3 -> P4 -> P5,
        then a re-curate loop: if a round produced new subs, curate again on the enlarged
        found-set and re-run permutation/brute, until no new subs or `max_rounds`.
        Returns {'root', 'found': sorted list, 'observed': sorted list, 'rounds': int,
                 'curated_words': int}."""
```
The orchestrator owns the single aiohttp session and the recurse/recurate loop. It reuses
the hunter's `found`, `observed`, `wildcard`, `verify_batch` for all state + validation.

## Degradation / safety
- No/invalid Anthropic key → `curate()` adds 0 words; pipeline == plain hunter. Must still run.
- Every phase wrapped so one failing phase doesn't abort the run (log + continue).
- Deterministic + reproducible except the single LLM call (seeded temperature 0 recommended).
