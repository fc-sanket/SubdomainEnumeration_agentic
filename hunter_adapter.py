"""hunter_adapter.py — load the vendored subdomain engine and build its objects.

The enumeration engine (subdomain_hunter.py) is VENDORED in this agent's own directory — this
is a self-contained agent, not a wrapper around an external file. The engine ships here with
the agent's patches (censys Platform API, redhuntlabs retirement, tool-group cleanup). This
module is the only place that knows where the engine lives and exposes the symbols the
orchestrator drives:
  SubdomainHunter: found/observed/wildcard/checked state, verify_batch, brute_force,
                   dns_walk, permutations_of, _extract_target_tokens, depth_of, record_observed
  APISources.run_all(session)           — Phase 1
  run_external_tools(root, ...)          — Phase 0
  zone_transfer_sync(root)               — Phase 2
  terminate_all_tools()                  — kill external-tool groups on stop

SUBHUNTER_PATH still overrides the engine path (e.g. to pin a specific build in a container).
"""
import importlib.util
import os
import pathlib

_DEFAULT_HUNTER = os.environ.get("SUBHUNTER_PATH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "subdomain_hunter.py")

def load_hunter(path: str | None = None):
    """Load the vendored engine module object via importlib from the agent directory."""
    p = pathlib.Path(path or _DEFAULT_HUNTER)
    if not p.exists():
        raise FileNotFoundError(
            f"vendored subdomain engine not found at {p} (set SUBHUNTER_PATH to override)")
    spec = importlib.util.spec_from_file_location("subhunter_engine", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def build_engine(root, keys, *, wordlist=None, max_depth=4, concurrency=100,
                 start_phase=1, logger=None, hunter_path=None, **kwargs):
    """Return (hunter_module, SubdomainHunter instance, DeadKey instance).

    The SubdomainHunter is the shared state + method surface the orchestrator drives.
    `keys` is the provider->key dict the hunter's APISources expects (may be empty — the
    pipeline still runs on keyless sources).
    """
    mod = load_hunter(hunter_path)
    dead = mod.DeadKey()
    hunter = mod.SubdomainHunter(
        root, keys, dead,
        wordlist=wordlist or list(mod.BUILTIN_WORDS),
        max_depth=max_depth,
        concurrency=concurrency,
        start_phase=start_phase,
        logger=logger,
        **kwargs,
    )
    return mod, hunter, dead
