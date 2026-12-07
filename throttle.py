"""throttle.py — adaptive rate control so active enumeration can't DoS the target.

Two pieces:
  • DynamicThrottle — an async gate (like a Semaphore) whose effective limit can be changed
    on the fly. The hunter's brute runs through it (`async with self.sem:`), so lowering the
    limit immediately slows new DNS work while in-flight work drains.
  • HealthMonitor — measures the target's DNS health along the SAME path the brute stresses:
    it resolves cache-busting random labels under the target root through the brute's own
    public-resolver pool (DNS_SERVERS[:4]). On a cache-miss that query is forwarded to the
    target's authoritative NS — exactly the work each brute guess generates. It compares
    latency / timeout-rate to a baseline and calls throttle.set_limit() to back off when the
    target strains, ramping back up (never above the tester's ceiling) when it recovers.

Probing the brute's real path (resolver → authoritative NS), not the NS directly, means the
signal reflects what the brute actually experiences: authoritative-NS strain AND resolver-side
rate-limiting of our IP both show up, and both are real constraints on the brute. Target-health
driven, so it protects any target regardless of the tester's --concurrency.
"""
import asyncio
import random
import string
import time

DNS_SERVERS = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"]

try:
    import dns.asyncquery
    import dns.asyncresolver
    import dns.message
    import dns.resolver
    _HAVE_DNS = True
except Exception:
    _HAVE_DNS = False

class DynamicThrottle:
    """Async context-manager gate with a runtime-adjustable concurrency limit."""

    def __init__(self, limit, maximum):
        self.maximum = max(1, int(maximum))
        self.limit = max(1, min(int(limit), self.maximum))
        self._active = 0
        self._cond = asyncio.Condition()

    def set_limit(self, n):
        self.limit = max(1, min(int(n), self.maximum))

    async def acquire(self):
        async with self._cond:
            while self._active >= self.limit:
                try:
                    await asyncio.wait_for(self._cond.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
            self._active += 1

    async def release(self):
        async with self._cond:
            self._active -= 1
            self._cond.notify(1)

    async def __aenter__(self):
        await self.acquire()
        return self

    async def __aexit__(self, *exc):
        await self.release()

    @property
    def in_use(self):
        return self._active

def _rand_label(n=14):
    return "hc" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

async def _resolver_probe(resolver_ip, root):
    """Resolve a cache-busting random label under `root` through ONE public resolver — exactly
    the path the brute stresses (resolver → target authoritative NS on a cache-miss).

    Returns round-trip latency (seconds) on any authoritative answer — NXDOMAIN included, which
    is the normal, healthy reply for a random label — or None on timeout / SERVFAIL (the strain
    signal: the same failure a brute guess would hit right now)."""
    if not _HAVE_DNS:
        return None
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = [resolver_ip]
    r.timeout = 2
    r.lifetime = 4
    qname = f"{_rand_label()}.{root}"
    t = time.monotonic()
    try:
        await r.resolve(qname, "A")
        return time.monotonic() - t
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return time.monotonic() - t
    except Exception:
        return None

async def _default_ns_ips(root):
    """Resolve the target's authoritative NS hostnames to IPs — the CLIENT's own DNS servers,
    which are the thing a brute could actually take down. Empty on failure."""
    if not _HAVE_DNS:
        return []
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = list(DNS_SERVERS)
    r.timeout = 3
    r.lifetime = 6
    ips = []
    try:
        for rr in await r.resolve(root, "NS"):
            name = str(rr.target).rstrip(".")
            try:
                for a in await r.resolve(name, "A"):
                    ips.append(str(a))
            except Exception:
                pass
    except Exception:
        pass
    return list(dict.fromkeys(ips))

async def _ns_probe(ns_ip, root):
    """Query a cache-busting NXDOMAIN DIRECTLY at the target's authoritative NS. This measures
    the CLIENT'S OWN DNS health — the real DoS target — independent of whether OUR public
    resolvers are rate-limiting us. Returns latency (s) on any answer, or None on timeout."""
    if not _HAVE_DNS:
        return None
    q = dns.message.make_query(f"{_rand_label()}.{root}", "A")
    t = time.monotonic()
    try:
        await dns.asyncquery.udp(q, ns_ip, timeout=3)
        return time.monotonic() - t
    except Exception:
        return None

class HealthMonitor:
    """Protects the CLIENT, not our own throughput. It watches the target's OWN authoritative
    nameserver directly (the thing a brute could actually take down) and backs the throttle off
    ONLY when the client's NS strains. When our public resolvers rate-limit US but the client is
    healthy, it HOLDS the rate instead of flooring — so a robust client is enumerated deep and
    fast, while a fragile client's NS still triggers a real back-off. If the client NS can't be
    probed (unresolvable / UDP egress filtered) it falls back to the resolver-path signal."""

    def __init__(self, root, throttle, log_fn=None, *, resolvers=None, interval=3.0,
                 backoff_factor=4.0, floor=5, probes_per_cycle=3,
                 ns_fn=_default_ns_ips, client_probe_fn=_ns_probe,
                 resolver_probe_fn=_resolver_probe):
        self.root = root
        self.throttle = throttle
        self.log = log_fn or (lambda *a, **k: None)
        self.resolvers = list(DNS_SERVERS) if resolvers is None else list(resolvers)
        self.interval = interval
        self.backoff_factor = backoff_factor
        self.floor = floor
        self.probes_per_cycle = max(1, int(probes_per_cycle))
        self._ns_fn = ns_fn
        self._client_probe = client_probe_fn
        self._resolver_probe = resolver_probe_fn
        self._stop = False
        self.enabled = False
        self.client_mode = False
        self.baseline = None
        self.backoffs = 0
        self.min_limit = throttle.limit
        self.ns = []
        self._rr = 0

    def stop(self):
        self._stop = True

    def _next_resolver(self):
        r = self.resolvers[self._rr % len(self.resolvers)]
        self._rr += 1
        return r

    @staticmethod
    def _summarize(res):
        lats = [x for x in res if isinstance(x, float)]
        frac = 1.0 - (len(lats) / len(res)) if res else 1.0
        med = sorted(lats)[len(lats) // 2] if lats else None
        return med, frac

    async def _client_cycle(self):
        """Probe the CLIENT's authoritative NS directly. (median_latency_or_None, timeout_frac)."""
        if not self.ns:
            return None, 1.0
        picks = [self.ns[i % len(self.ns)] for i in range(self.probes_per_cycle)]
        res = await asyncio.gather(*[self._client_probe(ip, self.root) for ip in picks],
                                   return_exceptions=True)
        return self._summarize(res)

    async def _resolver_cycle(self):
        """Probe OUR public-resolver path (what the brute goes through). Tells resolver-side
        rate-limiting apart from real client strain."""
        picks = [self._next_resolver() for _ in range(self.probes_per_cycle)]
        res = await asyncio.gather(*[self._resolver_probe(p, self.root) for p in picks],
                                   return_exceptions=True)
        return self._summarize(res)

    async def _sleep_interval(self):
        step = min(0.5, self.interval)
        slept = 0.0
        while slept < self.interval and not self._stop:
            await asyncio.sleep(step)
            slept += step

    def _is_strained(self, med, frac):
        return (frac >= 0.5) or (med is not None and med > self.backoff_factor * self.baseline + 0.3)

    def _back_off(self, med, frac, who):
        old = self.throttle.limit
        self.throttle.set_limit(max(self.floor, old // 2))
        self.min_limit = min(self.min_limit, self.throttle.limit)
        self.backoffs += 1
        shown = (f"{int(frac * 100)}% timeouts" if frac >= 0.5
                 else f"{med * 1000:.0f}ms vs {self.baseline * 1000:.0f}ms base")
        self.log(f"{who} ({shown}) — throttle {old}→{self.throttle.limit}", "🐢")

    def _ramp(self):
        if self.throttle.limit < self.throttle.maximum:
            old = self.throttle.limit
            self.throttle.set_limit(min(self.throttle.maximum, old + max(8, old // 2)))
            self.log(f"client healthy — throttle {old}→{self.throttle.limit}", "🐇")

    async def _warm_up(self, cycle):
        base = []
        for _ in range(3):
            med, _ = await cycle()
            if med is not None:
                base.append(med)
            await asyncio.sleep(0.2)
        return base

    async def run(self):
        self.ns = await self._ns_fn(self.root) if self._ns_fn else []
        base = await self._warm_up(self._client_cycle) if self.ns else []
        if base:
            self.client_mode = True
        else:
            if not self.resolvers:
                self.throttle.set_limit(self.throttle.maximum)
                self.log("adaptive throttle OFF — client NS unreachable and no resolver pool; "
                         f"running at ceiling {self.throttle.maximum}", "🩺")
                return
            base = await self._warm_up(self._resolver_cycle)
            if not base:
                self.throttle.set_limit(self.throttle.maximum)
                self.log("adaptive throttle OFF — neither the client NS nor the resolver path "
                         f"answers; running at ceiling {self.throttle.maximum}", "🩺")
                return
            self.client_mode = False
        self.baseline = sorted(base)[len(base) // 2]
        self.enabled = True
        watching = (f"CLIENT NS {self.ns[0]}" if self.client_mode
                    else "resolver path (client NS unreachable)")
        self.log(f"adaptive throttle ON — watching {watching}, baseline {self.baseline * 1000:.0f}ms; "
                 f"warm-start {self.throttle.limit}, ramping toward ceiling {self.throttle.maximum} "
                 f"while the client stays healthy", "🩺")
        healthy = 0
        while not self._stop:
            await self._sleep_interval()
            if self._stop:
                break
            if self.client_mode:
                med, frac = await self._client_cycle()
                if self._is_strained(med, frac):
                    self._back_off(med, frac, "CLIENT DNS strained — protecting target")
                    healthy = 0
                    continue
                _, rfrac = await self._resolver_cycle()
                if rfrac >= 0.5:
                    self.log("resolvers rate-limiting us but CLIENT NS healthy — holding rate, "
                             f"not backing off (throttle {self.throttle.limit})", "🚦")
                healthy += 1
            else:
                med, frac = await self._resolver_cycle()
                if self._is_strained(med, frac):
                    self._back_off(med, frac, "DNS path strained")
                    healthy = 0
                    continue
                healthy += 1
            if healthy >= 2:
                self._ramp()
                healthy = 0

    def stats(self):
        return {"enabled": self.enabled,
                "mode": "client-ns" if self.client_mode else "resolver-path",
                "baseline_ms": round((self.baseline or 0) * 1000),
                "backoffs": self.backoffs,
                "min_limit": self.min_limit,
                "final_limit": self.throttle.limit}
