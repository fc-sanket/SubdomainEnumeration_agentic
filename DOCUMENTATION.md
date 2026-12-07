# Subdomain Orchestrator — Technical Documentation

An autonomous, device-independent **subdomain-enumeration agent**. An LLM orchestrator drives a
vendored deterministic engine through six phases, enhances the wordlist with LLM-curated seeds,
loops until returns diminish, and verifies every candidate by DNS before reporting. Its single
goal is **recall** — surface every live subdomain of a target — while never taking the target down.

---

## 1. Overview

| Property | Value |
|----------|-------|
| Goal | Maximum recall of resolving subdomains |
| Shape | LLM orchestrator over a vendored deterministic engine |
| Autonomy | Picks tools, context, rounds, depth and rate itself; the operator sets only target + aggressiveness ceiling |
| Safety | Adaptive throttle keyed on the client's own DNS; validated inputs; SSRF/injection guards; tool cleanup on stop |
| Deployment | Self-contained; runs locally or in Docker; no device-specific paths |
| Keys | All read from `.env` (Anthropic + passive-source providers) |

The agent is "agentic" in exactly one place: an LLM proposes **target-specific wordlist seeds**
each round from what has been discovered. Everything that touches the network — resolution,
brute force, permutation, validation — is the engine's deterministic, reproducible code.

---

## 2. Architecture

```
operator: domain + --concurrency ceiling
        │
        ▼
  Orchestrator (orchestrator.py)
        │  auto-context (homepage → brand/tech signals, fenced as untrusted)
        │
        ├─ wildcard   → engine.wildcard.probe        (wildcard DNS detection)
        ├─ Phase 0    → run_external_tools            (subfinder, assetfinder, amass, …)
        ├─ Phase 1    → APISources.run_all            (~25 passive OSINT sources)
        ├─ Phase 2    → zone_transfer_sync            (AXFR attempt)
        │
        │  ── re-curate loop (up to 6 rounds, ROI-bounded) ──
        ├─ Phase 2.5  → curate: engine token-mining + LLM seeds → prepend to wordlist
        ├─ Phase 3    → brute_force                   (wordlist brute, through the throttle)
        ├─ Phase 4    → dns_walk                      (record mining on found subs)
        ├─ Phase 5    → permutations_of               (permutation expansion)
        │  feedback: which LLM words resolved → steer the next round
        │
        ▼
  Validator → engine.verify_batch  (resolve → wildcard filter → non-routable filter → dedup)
        │
        ▼
  Result JSON (found vs observed, stats, throttle, llm feedback)
```

The orchestrator treats each phase as a **sub-agent**: a thin async method that calls the
engine's existing public methods. A failing phase is isolated (`_safe`) and never aborts the run.

### Files

| File | Role |
|------|------|
| `orchestrator.py` | Sequences the phases + the re-curate loop; CLI entrypoint; key loading; tool cleanup |
| `curator.py` | The one LLM piece: generates target-specific subdomain labels. Pure, mockable, degrades to `[]` |
| `throttle.py` | `DynamicThrottle` (adjustable async gate) + `HealthMonitor` (client-DNS-aware rate control) |
| `autocontext.py` | Fetches the target homepage and extracts brand/tech signals (SSRF-guarded) |
| `hunter_adapter.py` | Loads the vendored engine via importlib and builds its objects |
| `subdomain_hunter.py` | **Vendored** deterministic engine (with the agent's patches) |
| `requirements.txt` | Python deps + pip-installable tools |
| `Dockerfile`, `entrypoint.sh`, `install.sh` | Device-independent build/run |
| `.env.example` | Key template (copy to `.env`) |
| `tests/` | Mocked unit + integration tests (no key/network needed) |

---

## 3. How a run works

1. **Auto-context** — fetches `https://<target>` (one in-scope request), extracts title /
   description / keywords / generator / server tech, and fences it as untrusted data for the LLM.
   Disable with `--no-auto-context`.
2. **Wildcard probe** — detects `*.<target>` wildcard DNS so false positives are filtered later.
3. **Phase 0 — external tools** — runs the installed subdomain tools in parallel (katana excluded
   by default: it is a site crawler, slow and marginal for subdomains).
4. **Phase 1 — passive OSINT** — ~25 sources (crt.sh, SecurityTrails, VirusTotal, Chaos, Shodan,
   …) via one async HTTP session. Bounded by a phase budget.
5. **Phase 2 — AXFR** — attempts a zone transfer (usually refused; occasionally a jackpot).
6. **Re-curate loop** (active runs, up to `max_rounds=6`, ROI-bounded):
   - **Curate (Phase 2.5)** — the engine mines tokens from found subs, the LLM proposes new
     target-specific labels, and both are prepended to the wordlist.
   - **Phase 3 — brute** — resolves the wordlist through the adaptive throttle.
   - **Phase 4 — dns_walk** — mines CNAME/MX/NS/TXT records of found subs for more in-scope names.
   - **Phase 5 — permutations** — expands found names (env/region/number permutations).
   - **Feedback** — which LLM words resolved is tracked and fed back so the next round favors
     productive patterns and avoids barren ones.
   - **ROI stop** — a round yielding < 10% of the best round's gain ends the loop early.
7. **Validation** runs inside every phase: `verify_batch` resolves each candidate, drops
   wildcard matches and non-routable (loopback/private) answers, and dedups. Only names that
   actually resolve land in `found`; everything ever seen lands in `observed`.

`--passive-only` skips Phase 0 and the active loop entirely (OSINT + AXFR + one DNS-walk only).

---

## 4. The adaptive throttle

Active enumeration must not take the client down. The throttle protects the **client**, not our
own throughput.

- **`DynamicThrottle`** replaces the engine's fixed brute semaphore with a gate whose limit can
  change mid-run. Lowering it immediately slows new DNS work while in-flight work drains.
- **`HealthMonitor`** watches the target's **own authoritative nameserver directly** — resolving
  cache-busting NXDOMAIN queries straight at the client's NS, which is the real DoS target.
  - **Warm-start**: begins at `min(concurrency, max(8, concurrency//4))` — well below the ceiling
    — so it never slams the target at full rate from t=0.
  - **Ramp up** toward the operator's `--concurrency` ceiling while the client NS stays healthy.
  - **Back off** (halve, down to a floor of 5) when the client NS strains (timeouts or latency
    blow-out). This is the "don't down the client" guarantee.
  - **Hold the rate** when *our public resolvers* rate-limit *us* but the client NS is healthy —
    that is our bottleneck, not client harm, so it does not floor (this is the "go deeper" part).
  - **Fallback**: if the client NS can't be probed (UDP/53 egress filtered), it falls back to the
    resolver-path signal (more conservative). With no usable signal at all, it runs at the ceiling.
- Phase 4 (dns_walk) also runs through the throttle, so it backs off with the brute.

`stats()` reports `mode` (`client-ns` or `resolver-path`), baseline latency, backoff count, and
the min/final limits in the result JSON.

---

## 5. The LLM curator

- `curator.py` asks an LLM (default `claude-sonnet-5-5`, override with `ANTHROPIC_MODEL`) for up
  to N new subdomain **labels** given the target, a sample of discovered subs, and the fenced
  auto-context.
- Output is parsed against a strict DNS-label regex, so even a prompt-injected homepage can at
  most influence *which labels get brute-forced* — never execute anything.
- **Degrades to `[]`** on any error (no key, API failure): the pipeline then runs as the plain
  deterministic engine. The LLM is never a hard dependency.
- **Cost**: ~1–3 calls per run (one per round, ROI-bounded), ~545 input / ~900 output tokens each
  ≈ **~$0.01–0.03 per run** on Sonnet 5.5. The real budget is the OSINT provider subscriptions.

---

## 6. Configuration — `.env`

All keys are environment variables, loaded from a `.env` file next to the agent. Copy the
template and fill in what you have; missing keys simply disable their source.

```bash
cp .env.example .env
```

| Variable | Purpose |
|----------|---------|
| `ANTHROPIC_API_KEY` | LLM curator (without it, the run degrades to the plain engine) |
| `ANTHROPIC_MODEL` | Curator model (default `claude-sonnet-5-5`) |
| `<PROVIDER>_API_KEY` | Simple passive sources: `SHODAN`, `SECURITYTRAILS`, `VIRUSTOTAL`, `CHAOS`, `FULLHUNT`, `NETLAS`, `LEAKIX`, `BEVIGIL`, `BINARYEDGE`, `INTELX`, `GITHUB`, `HUNTER`, `WHOISXMLAPI`, `BUILTWITH`, `DNSDB`, `CERTSPOTTER` |
| `CENSYS_PAT`, `CENSYS_ORG_ID` | Censys Platform API credential |
| `FOFA_KEY`, `FOFA_EMAIL` | FOFA credential |
| `SUBHUNTER_PATH` | Override the vendored-engine path (e.g. to pin a build) |
| `AUTO_INSTALL` | `1` → entrypoint bootstraps missing deps before running |
| `PIP_FLAGS` | Passed to pip in `install.sh` (e.g. `--break-system-packages` on Kali) |

Keyless sources (crt.sh, hackertarget, wayback, rapiddns, alienvault, certspotter-free) always
run, so the agent is useful with zero provider keys.

---

## 7. Installation & deployment

Self-contained and device-independent — no hardcoded paths.

### Docker (recommended)
Tools and dependencies are baked into the image.
```bash
docker build -t subdomain-agent .
docker run --rm --env-file .env subdomain-agent bitwarden.com
```

### Local
`install.sh` installs Python deps + external tools, skipping anything already present.
```bash
./install.sh                    # Debian/Kali: PIP_FLAGS=--break-system-packages ./install.sh
cp .env.example .env            # fill in keys
python3 orchestrator.py bitwarden.com
```

Set `AUTO_INSTALL=1` to have the entrypoint bootstrap missing dependencies on start. A missing
external tool is skipped, never fatal.

### Dependencies
- **Python** (`requirements.txt`): anthropic, aiohttp, aiodns, dnspython, requests, PyYAML, plus
  the pip tools subdominator, sublist3r, bbot.
- **External binaries** (via `install.sh` / Docker): subfinder, assetfinder, katana, puredns (Go),
  massdns (C). The engine skips any that are absent.

---

## 8. Usage

```bash
python3 orchestrator.py <domain> [options]
```

| Flag | Purpose |
|------|---------|
| `--concurrency N` | Aggressiveness **ceiling** (default 50) — the most load allowed, not the start rate. The agent warm-starts below it and the throttle ramps toward it only while the client's DNS stays healthy. Low (10–20) for fragile infra, 100+ for robust. |
| `--passive-only` | Skip all active brute/permutation — OSINT sources only. For a client asset too fragile to touch actively. |
| `--no-auto-context` | Don't fetch the target homepage (OPSEC: zero contact with its web server). |
| `--output FILE` | Write result JSON to a file (also printed to stdout). |

Everything else is the agent's own decision: LLM on/off (always on, self-degrading), which
Phase-0 tools (all installed), context gathering, and effort/rounds/depth (ROI-bounded, capped).

---

## 9. Output

Result is a JSON object (stdout, and `--output` file):

| Field | Meaning |
|-------|---------|
| `root` | Normalized target |
| `status` | `complete`, or `error` if a count-critical phase failed (results are then partial) |
| `errors` | List of `{phase, error, critical}` for every failure recorded during the run |
| `found` | Subdomains that currently **resolve** (the deliverable) |
| `observed` | Every name seen from any source (resolving or not) |
| `total` | `len(found)` |
| `rounds` | Re-curate rounds executed |
| `curated_words`, `llm_words` | Words added to the wordlist; words uniquely from the LLM |
| `elapsed` | Seconds |
| `source_stats` | Per passive source: `{count, status}` |
| `external_stats` | Per Phase-0 tool |
| `key_status` | Providers grouped `live` / `dead` / `no_key` / `error` |
| `throttle` | Adaptive-throttle `{mode, baseline_ms, backoffs, min_limit, final_limit}` |
| `llm_feedback` | Which LLM words proved productive vs barren |
| `context_used` | The (fenced) auto-context passed to the LLM |

---

## 10. Safety, authorization & hardening

- **Authorization** — active enumeration (DNS brute + site crawl) should target only assets you
  own or are authorized to test (e.g. a public bug-bounty scope). Passive mode only reads public
  OSINT and never contacts the target.
- **Input validation** — the target is normalized and validated against a hostname regex before
  it reaches tool argv, request URLs or search queries; IPs, `localhost`, shell metacharacters and
  quotes are rejected.
- **SSRF guard** — auto-context follows redirects only to hosts within the target domain; an
  off-target or internal-IP redirect is refused.
- **Prompt-injection containment** — homepage text is fenced as untrusted data, and LLM output is
  parsed against a strict DNS-label regex, bounding the blast radius to "which labels get tried".
- **No secret leakage** — results carry provider *names* only; keys are never printed or exported.
- **Tool cleanup** — external tools run in their own process groups; on SIGINT/SIGTERM/exit the
  agent group-kills them, so stopping the run never leaves a tool hammering the target.

## Error handling & result integrity

The agent never silently produces a reduced count:

- **Count-critical phases** (Phase 0/1/3/4/5 — the ones that contribute subdomains) **fail
  loud**: on any exception the full error + traceback is logged, recorded in `errors`, the run
  **stops**, the result is emitted with `status: "error"` and whatever was found so far (clearly
  marked partial), and the process exits **non-zero**. You never get a result that looks complete
  but silently dropped a phase.
- **Bonus phases** (wildcard detection, AXFR, the LLM curator) record their error and continue —
  their failure does not reduce the true count.
- **Per-source / per-tool / per-item failures** are handled inside the engine (a dead key or a
  missing tool is one source not contributing, not a lost count) and surface in `source_stats` /
  `key_status` / `external_stats`.

## Large targets

The agent does not truncate on big assets. There are **no result-cutting wall-clock budgets** on
discovery or verification — those phases run to completion. Forward progress (no true hang) is
guaranteed by the engine's per-request timeouts and the adaptive throttle, so a large client
simply takes longer; it is never cut short, and the count is never reduced to beat a timer. The
only time-bound left is a short guard on the AXFR nameserver lookup (which can hang on a flaky
system resolver and never contributes meaningfully to the count).

---

## 11. Passive sources & external tools

- **Keyless passive**: crt.sh, hackertarget, wayback (CDX), rapiddns, alienvault OTX, certspotter.
- **Keyed passive**: SecurityTrails, VirusTotal, Chaos, Shodan, LeakIX, Netlas, BinaryEdge,
  BeVigil, IntelX, GitHub, Hunter.io, WhoisXMLAPI, BuiltWith, DNSDB, FullHunt, Censys, FOFA.
- **External tools (Phase 0)**: subfinder, assetfinder, amass, findomain, sublist3r, subdominator,
  bbot, puredns, massdns. (katana is available but excluded from the default set.)

### Retired upstreams (patched)
- **Censys** — migrated to the Platform API (`api.platform.censys.io/v3`, Bearer PAT + org id);
  the legacy Search API was retired. Needs `CENSYS_PAT` + `CENSYS_ORG_ID`.
- **RedHunt Labs** — the community recon host no longer resolves; the source short-circuits to
  `endpoint_retired` with no network call.

---

## 12. Testing

```bash
for t in tests/test_*.py; do python3 "$t"; done
```

- `test_curator` — label parsing, caps, graceful degradation.
- `test_autocontext` — signal extraction, SSRF in-scope guard, failure degradation.
- `test_throttle` — client-strain backoff + recovery, **hold-rate-on-resolver-rate-limit**,
  warm-start ramp, resolver-path fallback, disable-to-ceiling, probe-exception resilience.
- `test_integration` — full pipeline wiring (mocked LLM + network), domain-validation rejection,
  subprocess-group cleanup.

No API key or live network is required; the LLM and all network surfaces are mocked.

---

## 13. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| LLM adds 0 words | No/invalid `ANTHROPIC_API_KEY`, or wrong `ANTHROPIC_MODEL`. The run still completes as the plain engine. |
| A provider shows `error`/`dead` | Key invalid/expired/over-quota — rotate it. `no_key` = not set in `.env`. |
| All passive sources return 0 fast | Host DNS/egress issue for aiohttp; the agent uses an async resolver on public nameservers to avoid a broken system resolver. |
| Throttle pinned low on a robust target | Our egress is saturating (the probe shares our interface with the brute). Raise egress capacity / resolver pool, or lower `--concurrency`. |
| A tool never appears in `external_stats` | Not installed — run `install.sh` or use Docker. Missing tools are skipped, not fatal. |
| Censys `no_key` despite a key | Needs the **Platform** credential (`CENSYS_PAT` + `CENSYS_ORG_ID`), not the legacy id/secret. |

---

## 14. Design decisions

- **Vendored engine, not an external dependency** — the agent ships its own copy of the engine so
  it is self-contained and reproducible anywhere.
- **Deterministic sub-agents** — phases call the engine's methods directly with no per-step LLM;
  "run a tool and report back" is a subprocess, not a reasoning task, so it costs nothing and never
  fails from model error. The LLM is used only where judgment helps: wordlist seeding.
- **Operator sets intent + aggressiveness only** — target and a rate ceiling. Tool choice, context,
  depth, rounds and the actual rate are the agent's to decide (and self-limit).
- **Recall over precision** — the agent surfaces every candidate and lets the DNS verifier decide;
  `found` vs `observed` keeps the live surface separate from historical noise.
