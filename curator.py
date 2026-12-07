"""curator.py — LLM seed generator for the subdomain orchestrator.

The one AI piece of the pipeline. Reads already-discovered subdomains for a
target plus optional context (homepage text / brand / tech) and asks an LLM for
MORE target-specific subdomain labels (service/env/region/number permutation
seeds) to brute-force. Pure, mockable, and degrades to `[]` on any failure so
the deterministic hunter still runs on its own wordlist.

FROZEN interface (see DESIGN.md):
    Curator(model, api_key, max_tokens)
    Curator._call_llm(prompt) -> str          # the ONLY network call (test seam)
    Curator.generate(root, found_subs, context, n) -> list[str]   # SYNC
"""

import os
import re
import sys

_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

_STRIP_CHARS = " \t\r\n\"'`*#.,;:()[]{}<>|•◦‣·-"

class Curator:
    def __init__(self, model="claude-sonnet-5-5", api_key=None, max_tokens=2048):
        self.model = model
        self.api_key = api_key
        self.max_tokens = max_tokens

    def _call_llm(self, prompt: str) -> str:
        """Build an Anthropic client and return the concatenated response text.

        This is the ONLY network call and the single seam tests monkeypatch.
        """
        import anthropic

        key = self.api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise RuntimeError("no Anthropic API key (api_key arg or ANTHROPIC_API_KEY)")

        client = anthropic.Anthropic(api_key=key, timeout=45)
        kwargs = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            messages=[{"role": "user", "content": prompt}],
        )
        try:
            resp = client.messages.create(temperature=0, **kwargs)
        except TypeError:
            resp = client.messages.create(**kwargs)
        parts = []
        for block in getattr(resp, "content", None) or []:
            text = getattr(block, "text", None)
            if text:
                parts.append(text)
        return "".join(parts)

    def _build_prompt(self, root: str, found_subs: list, context: str, n: int) -> str:
        sample = [s for s in found_subs if s][:80]
        sample_block = "\n".join(sample) if sample else "(none discovered yet)"
        ctx_block = (context or "").strip()
        if len(ctx_block) > 4000:
            ctx_block = ctx_block[:4000]
        ctx_section = f"\nTarget context (homepage text / brand / tech):\n{ctx_block}\n" if ctx_block else ""
        return (
            f"You are helping enumerate subdomains for the domain: {root}\n\n"
            f"Here is a sample of subdomains already discovered for this target:\n"
            f"{sample_block}\n"
            f"{ctx_section}\n"
            f"Infer the target's naming patterns (service names, environments like "
            f"prod/stage/dev/qa, regions like use1/euw1, and numeric suffixes) and "
            f"generate up to {n} NEW, target-specific subdomain LABELS likely to exist.\n\n"
            f"Rules for your answer:\n"
            f"- Output ONLY labels, one per line.\n"
            f"- Each label is lowercase, no dots, no spaces, a single DNS label.\n"
            f"- No explanations, numbering, bullets, or the root domain itself.\n"
            f"- Permute the discovered service/env/region/number tokens into new combos.\n"
        )

    def generate(self, root, found_subs, context="", n=200):
        """Return up to `n` target-specific subdomain labels. Never raises."""
        try:
            found_subs = list(found_subs or [])
            prompt = self._build_prompt(root, found_subs, context, n)
            raw = self._call_llm(prompt)
        except Exception as exc:
            print(f"[curator] generation failed: {exc}", file=sys.stderr)
            return []

        if not raw:
            print("[curator] empty model output", file=sys.stderr)
            return []

        root_labels = {p for p in str(root or "").lower().split(".") if p}

        out = []
        seen = set()
        try:
            for line in raw.splitlines():
                label = line.strip().strip(_STRIP_CHARS).lower()
                if not label:
                    continue
                if not _LABEL_RE.match(label):
                    continue
                if label in root_labels:
                    continue
                if label in seen:
                    continue
                seen.add(label)
                out.append(label)
                if len(out) >= n:
                    break
        except Exception as exc:
            print(f"[curator] parse failed: {exc}", file=sys.stderr)
            return []

        if not out:
            print("[curator] no valid labels parsed from model output", file=sys.stderr)
        return out
