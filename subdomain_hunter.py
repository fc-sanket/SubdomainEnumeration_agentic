#!/usr/bin/env python3
"""
Recursive Subdomain Hunter v4.7.11
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Single-key-per-service. When a key dies (401/403/429), the service is marked
dead, a loud error prints, scan continues with remaining sources. Exit code 2
if any keys died (CI/playbook can detect this).

Playbook-friendly defaults:
  - Bare invocation runs full scan with all phases
  - Auto-detects seclists wordlist if installed
  - Built-in 271-word fallback + any --wordlist + --extra-wordlist files
  - Parallel target mode for batch scans

Requires: pip install dnspython aiohttp
"""

import asyncio, aiohttp, argparse, base64, contextlib, io, json, os, re, sys, time, yaml
from collections import defaultdict
from datetime import datetime

import dns.asyncresolver, dns.query, dns.resolver, dns.zone

def _cgroup_memory_limit_bytes():
    """Return cgroup memory limit in bytes, or None if unlimited/unknown."""
    for path in (
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ):
        try:
            with open(path) as f:
                val = f.read().strip()
            if val in ("max", "9223372036854771712"):
                return None
            n = int(val)
            if n <= 0 or n >= 1 << 60:
                return None
            return n
        except (OSError, ValueError):
            continue
    return None

def get_memory_profile(explicit_mb=None, low_memory_flag=False):
    """
    Tune concurrency and batch sizes for available RAM.
    Honors SUBHUNTER_MEMORY_MB, cgroup limit, --low-memory, --memory-limit-mb.
    """
    limit_mb = None
    if explicit_mb is not None:
        limit_mb = int(explicit_mb)
    else:
        env = os.environ.get("SUBHUNTER_MEMORY_MB", "").strip()
        if env:
            try:
                limit_mb = int(env)
            except ValueError:
                pass
        if limit_mb is None:
            cg = _cgroup_memory_limit_bytes()
            if cg:
                limit_mb = cg // (1024 * 1024)

    if low_memory_flag and (limit_mb is None or limit_mb > 512):
        limit_mb = 512

    if limit_mb is None or limit_mb > 768:
        return {
            "label": "normal" + (f" ({limit_mb}MB)" if limit_mb else ""),
            "limit_mb": limit_mb,
            "slab_size": 5000,
            "brute_chunk": 50000,
            "external_tool_parallel": 0,
            "subprocess_stdout_cap": 100 * 1024 * 1024,
            "http_connector_limit": 200,
            "auto_concurrency": None,
            "auto_parallel_targets": None,
            "deep_wordlist_cap": None,
            "skip_auto_wordlist": False,
        }
    if limit_mb <= 512:
        return {
            "label": f"low-memory ({limit_mb}MB)",
            "limit_mb": limit_mb,
            "slab_size": 500,
            "brute_chunk": 5000,
            "external_tool_parallel": 1,
            "subprocess_stdout_cap": 8 * 1024 * 1024,
            "http_connector_limit": 50,
            "auto_concurrency": 50,
            "auto_parallel_targets": 1,
            "deep_wordlist_cap": 2000,
            "skip_auto_wordlist": True,
        }
    return {
        "label": f"constrained ({limit_mb}MB)",
        "limit_mb": limit_mb,
        "slab_size": 1500,
        "brute_chunk": 15000,
        "external_tool_parallel": 2,
        "subprocess_stdout_cap": 32 * 1024 * 1024,
        "http_connector_limit": 100,
        "auto_concurrency": 150,
        "auto_parallel_targets": 2,
        "deep_wordlist_cap": 5000,
        "skip_auto_wordlist": False,
    }

DEAD_KEY_STATUS = {401, 403, 429}

DEFAULT_WORDLIST_PATHS = [
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt",
    "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-110000.txt",
    "/usr/share/wordlists/amass/subdomains-top1mil-110000.txt",
    "/usr/share/wordlists/dns/subdomains-top1million-110000.txt",
]

DNS_SERVERS = ["8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1","9.9.9.9","208.67.222.222"]

BUILTIN_WORDS = [
    "www","mail","smtp","pop","pop3","imap","ftp","sftp","ssh","vpn","rdp",
    "remote","gateway","proxy","lb","ns","ns1","ns2","ns3","dns","dns1","dns2",
    "mx","mx1","mx2","api","api2","api3","apiv1","apiv2","rest","graphql",
    "app","app1","app2","portal","admin","panel","dashboard","control","manage",
    "backend","frontend","static","assets","cdn","media","img","images","files",
    "storage","dev","dev1","dev2","staging","stage","stg","test","test1","test2",
    "test3","qa","uat","sit","sandbox","demo","preview","preprod","prod","beta",
    "alpha","canary","sso","auth","login","signin","oauth","saml","ldap","ad",
    "identity","idp","monitor","grafana","kibana","elastic","logs","metrics",
    "jenkins","ci","cd","gitlab","git","jira","db","db1","db2","mysql","redis",
    "cache","internal","intranet","corp","office","hr","finance","crm","erp",
    "helpdesk","support","wiki","docs","service","services","ws","websocket",
    "k8s","docker","us","eu","ap","sg","in","uk","de","dc1","dc2",
    "netbanking","mobile","secure","cards","wallet","loans","insurance","invest",
    "payments","pay","upi","branch","atm","customer","retail","corporate",
    "v1","v2","v3","new","old","legacy","wap","m","touch","ios","android",
    "partner","partners","vendor","b2b","b2c","public","data","analytics",
    "uat1","uat2","sit1","sit2","perf","dr","backup","secondary","primary",
    "infra","devops","secops","iam","waf","fw","firewall","vpn1","vpn2",
    "extranet","dmz","bastion","jump","broker","integration","middleware",
    "apigw","apim","gw","gw2","lb1","lb2","haproxy","nginx","kafka","vault",
    "keycloak","ping","1","2","3","01","02","10","100",
]

PERMUTATION_WORDS = [
    "dev","stg","test","prod","old","new","v1","v2","v3","api","app","web",
    "admin","portal","secure","internal","1","2","3","01","02",
]

async def resolve_domain(domain):
    r = dns.asyncresolver.Resolver()
    r.nameservers = DNS_SERVERS[:4]; r.timeout = 2; r.lifetime = 4
    for rtype in ("A","AAAA","CNAME"):
        try:
            await r.resolve(domain, rtype); return True
        except Exception: pass
    return False

async def resolve_with_answers(domain):
    """
    Resolve a domain and return the sorted answer set as a frozenset.
    Used for wildcard fingerprinting — two domains that resolve to the
    same IPs/CNAME are likely both hitting a wildcard record.
    Returns None if domain doesn't resolve.
    """
    r = dns.asyncresolver.Resolver()
    r.nameservers = DNS_SERVERS[:4]; r.timeout = 2; r.lifetime = 4
    answers = set()
    for rtype in ("A", "AAAA", "CNAME"):
        try:
            ans = await r.resolve(domain, rtype)
            for rdata in ans:
                answers.add(str(rdata).rstrip("."))
        except Exception:
            pass
    return frozenset(answers) if answers else None

def is_non_routable_answers(answers):
    """
    Returns True if ALL resolved answers are non-routable (loopback/private/
    link-local/unspecified) — e.g. a subdomain that only resolves to 127.0.0.1.
    CNAME string answers (not raw IPs) are treated as routable/unknown, since
    we can't classify them as an IP.
    """
    import ipaddress
    if not answers:
        return False
    for a in answers:
        try:
            ip = ipaddress.ip_address(a)
            if not (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified):
                return False
        except ValueError:
            return False
    return True

def _random_label(length=12):
    """Generate a random subdomain label that's extremely unlikely to exist."""
    import random
    import string
    chars = string.ascii_lowercase + string.digits
    return "wildcardprobe" + "".join(random.choices(chars, k=length))

async def get_dns_records(domain):
    r = dns.asyncresolver.Resolver()
    r.nameservers = DNS_SERVERS[:4]; r.timeout = 3; r.lifetime = 6
    out = {}
    for rtype in ["A","AAAA","CNAME","MX","NS","TXT","SRV"]:
        try:
            ans = await r.resolve(domain, rtype)
            out[rtype] = [str(x) for x in ans]
        except Exception: pass
    return out

def zone_transfer_sync(domain):
    found = []
    try:
        for ns in dns.resolver.resolve(domain, "NS"):
            try:
                z = dns.zone.from_xfr(dns.query.xfr(str(ns).rstrip("."), domain, timeout=5))
                for name in z.nodes:
                    s = str(name)
                    if s != "@": found.append(f"{s}.{domain}")
            except Exception: pass
    except Exception: pass
    return found

class WildcardDetector:
    def __init__(self):
        self.fingerprints = {}
        self._lock = asyncio.Lock()
        self.trusted_subs = set()
        self.filtered_count = 0
        self.filtered_examples = []
        self.trusted_wildcard_collisions = 0
        self.trusted_collision_examples = []

    def mark_trusted(self, subs):
        """Mark a set of subdomains as passive/external-discovered.

        NOTE: this is a diagnostic label, not an exemption. A trusted
        candidate that matches a proven wildcard fingerprint is still
        filtered — see is_wildcard_response().
        """
        for s in subs:
            self.trusted_subs.add(s.lower())

    async def probe(self, parent_domain, log_fn=None):
        """
        Detect if *.parent_domain is a wildcard. Caches the result.
        Returns the fingerprint frozenset (empty = no wildcard, non-empty = wildcard).
        """
        async with self._lock:
            if parent_domain in self.fingerprints:
                return self.fingerprints[parent_domain]

            probe_results = []
            for _ in range(3):
                probe = f"{_random_label()}.{parent_domain}"
                ans = await resolve_with_answers(probe)
                if ans:
                    probe_results.append(ans)

            if len(probe_results) < 2:
                self.fingerprints[parent_domain] = frozenset()
                if log_fn:
                    log_fn(f"  ✅ No wildcard on *.{parent_domain}", "  ")
                return frozenset()

            common = probe_results[0]
            for other in probe_results[1:]:
                common = common & other

            self.fingerprints[parent_domain] = common
            if common and log_fn:
                short_answers = ", ".join(sorted(common))[:80]
                log_fn(f"🌀 Wildcard DNS on *.{parent_domain} → {short_answers}", "  ")
                log_fn(f"   Candidates resolving to these will be filtered", "  ")
            elif log_fn:
                log_fn(f"  ✅ No wildcard on *.{parent_domain}", "  ")
            return common

    async def is_wildcard_response(self, sub, dns_answers=None):
        """
        Check if a resolved subdomain is just hitting a wildcard.
        Returns True if it should be filtered.

        `dns_answers`: the answer set the caller already resolved for `sub`
        moments earlier (e.g. inside verify_batch's chk()). Reusing it avoids
        a second, redundant DNS round-trip here — under high concurrency that
        extra query can itself time out / SERVFAIL, and a naive "no answer ->
        not a wildcard" fallback would fail OPEN (i.e. let wildcard noise
        through) on a purely transient network hiccup. If the caller doesn't
        have an answer set handy, we resolve it ourselves as a fallback.

        Passive/external "trusted" subs are NOT exempt — see class docstring.
        """
        was_trusted = sub.lower() in self.trusted_subs

        parts = sub.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self.fingerprints:
                fingerprint = self.fingerprints[parent]
                if not fingerprint:
                    continue
                ans = dns_answers if dns_answers is not None else await resolve_with_answers(sub)
                if ans and ans.issubset(fingerprint):
                    self.filtered_count += 1
                    if was_trusted:
                        self.trusted_wildcard_collisions += 1
                        if len(self.trusted_collision_examples) < 10:
                            self.trusted_collision_examples.append(sub)
                    elif len(self.filtered_examples) < 10:
                        self.filtered_examples.append(sub)
                    return True
                return False
        return False

class DeadKey:
    def __init__(self):
        self.dead = {}
        self._lock = asyncio.Lock()

    async def mark(self, service, status, key_value, logger=None):
        async with self._lock:
            if service in self.dead: return
            masked = self._mask(key_value)
            self.dead[service] = (status, masked)
            msg1 = f"💀 KEY DIED: {service}  key={masked}  status=HTTP_{status}"
            msg2 = f"   Skipping {service} for the rest of this run."
            msg3 = f"   Replace the key in DEFAULT_KEYS or --keys-file and re-run."
            if logger is not None:
                logger.log(msg1, "💀")
                logger.log(msg2, "  ")
                logger.log(msg3, "  ")
            else:
                print(f"\n\033[91m{msg1}\033[0m", flush=True)
                print(msg2, flush=True)
                print(msg3 + "\n", flush=True)

    def _mask(self, key):
        if isinstance(key, dict):
            v = key.get("id") or key.get("key") or list(key.values())[0]
        else:
            v = str(key)
        if len(v) <= 12: return v[:2] + "***" + v[-2:]
        return v[:4] + "***" + v[-4:]

    def is_dead(self, service):
        return service in self.dead

class APISources:
    def __init__(self, keys, root, dead_tracker, logger=None):
        self.keys = keys
        self.root = root
        self.dead = dead_tracker
        self.logger = logger

    def _f(self, names):
        out = set()
        for n in names:
            if not n: continue
            n = n.lower().strip().lstrip("*.")
            if n.endswith(f".{self.root}") or n == self.root:
                out.add(n)
        return out

    async def _check_dead(self, service, status, key_value):
        if status in DEAD_KEY_STATUS:
            await self.dead.mark(service, status, key_value, logger=self.logger)

    async def _get(self, s, url, **kw):
        try:
            async with s.get(url, timeout=aiohttp.ClientTimeout(total=20), **kw) as r:
                try: return r.status, await r.json(content_type=None)
                except Exception: return r.status, {}
        except Exception as e:
            return 0, {"_error": str(e)[:80]}

    async def _post(self, s, url, **kw):
        try:
            async with s.post(url, timeout=aiohttp.ClientTimeout(total=20), **kw) as r:
                try: return r.status, await r.json(content_type=None)
                except Exception: return r.status, {}
        except Exception as e:
            return 0, {"_error": str(e)[:80]}

    async def _get_text(self, s, url, **kw):
        try:
            async with s.get(url, timeout=aiohttp.ClientTimeout(total=25), **kw) as r:
                return r.status, await r.text()
        except Exception:
            return 0, ""

    async def bevigil(self, s):
        if self.dead.is_dead("bevigil"): return set(), "bevigil", "dead"
        k = self.keys.get("bevigil", "")
        if not k: return set(), "bevigil", "no_key"
        url = f"https://osint.bevigil.com/api/{self.root}/subdomains/"
        hdrs = {"X-Access-Token": k, "User-Agent": "Mozilla/5.0", "Accept": "application/json"}
        st = 0
        for _ in range(2):
            st, d = await self._get(s, url, headers=hdrs)
            if st == 200 and isinstance(d, dict):
                return self._f(d.get("subdomains", [])), "bevigil", "ok"
            if st != 0: break
            await asyncio.sleep(1)
        await self._check_dead("bevigil", st, k)
        return set(), "bevigil", f"HTTP_{st}"

    async def binaryedge(self, s):
        if self.dead.is_dead("binaryedge"): return set(), "binaryedge", "dead"
        k = self.keys.get("binaryedge", "")
        if not k: return set(), "binaryedge", "no_key"
        found = set(); last = 0
        for page in range(1, 11):
            st, d = await self._get(s,
                f"https://api.binaryedge.io/v2/query/domains/subdomain/{self.root}",
                params={"page": page}, headers={"X-Key": k})
            last = st
            if st != 200: break
            evts = d.get("events", []) if isinstance(d, dict) else []
            found.update(self._f(evts))
            if not evts or page >= d.get("pagesize", 1): break
        if last == 200: return found, "binaryedge", "ok"
        await self._check_dead("binaryedge", last, k)
        return found, "binaryedge", f"HTTP_{last}"

    async def censys(self, s):
        if self.dead.is_dead("censys"): return set(), "censys", "dead"
        cred = self.keys.get("censys")
        if not isinstance(cred, dict): return set(), "censys", "no_key"
        pat = cred.get("pat") or cred.get("token") or cred.get("api_token", "")
        org = cred.get("org_id") or cred.get("org") or cred.get("organization_id", "")
        if not pat or not org: return set(), "censys", "no_key"
        found = set(); cursor = None; last = 0
        for _ in range(5):
            body = {"query": f'certificate.parsed.names: "{self.root}"', "page_size": 100}
            if cursor: body["cursor"] = cursor
            st, d = await self._post(s,
                "https://api.platform.censys.io/v3/global/search/query",
                params={"organization_id": org},
                headers={"Authorization": f"Bearer {pat}"},
                json=body)
            last = st
            if st != 200 or not isinstance(d, dict): break
            result = d.get("result", d)
            hits = result.get("hits") or result.get("results") or []
            for hit in hits:
                cert = hit.get("certificate", hit)
                names = (cert.get("parsed", {}).get("names")
                         or cert.get("names") or hit.get("names") or [])
                found.update(self._f(names))
            cursor = result.get("next_cursor") or result.get("cursor")
            if not cursor: break
        if last == 200: return found, "censys", "ok"
        await self._check_dead("censys", last, cred)
        return found, "censys", f"HTTP_{last}"

    async def certspotter(self, s):
        if self.dead.is_dead("certspotter"): return set(), "certspotter", "dead"
        k = self.keys.get("certspotter", "")
        if not k: return set(), "certspotter", "no_key"
        st, d = await self._get(s, "https://api.certspotter.com/v1/issuances",
            params={"domain": self.root, "include_subdomains": "true",
                    "expand": "dns_names"},
            headers={"Authorization": f"Bearer {k}"})
        if st == 200 and isinstance(d, list):
            found = set()
            for e in d: found.update(self._f(e.get("dns_names", [])))
            return found, "certspotter", "ok"
        await self._check_dead("certspotter", st, k)
        return set(), "certspotter", f"HTTP_{st}"

    async def chaos(self, s):
        if self.dead.is_dead("chaos"): return set(), "chaos", "dead"
        k = self.keys.get("chaos", "")
        if not k: return set(), "chaos", "no_key"
        st, d = await self._get(s,
            f"https://dns.projectdiscovery.io/dns/{self.root}/subdomains",
            headers={"Authorization": k})
        if st == 200 and isinstance(d, dict):
            return self._f([f"{x}.{self.root}" for x in d.get("subdomains", [])]), "chaos", "ok"
        await self._check_dead("chaos", st, k)
        return set(), "chaos", f"HTTP_{st}"

    async def dnsdb(self, s):
        if self.dead.is_dead("dnsdb"): return set(), "dnsdb", "dead"
        k = self.keys.get("dnsdb", "")
        if not k: return set(), "dnsdb", "no_key"
        st, txt = await self._get_text(s,
            f"https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/*.{self.root}",
            headers={"X-API-Key": k, "Accept": "application/x-ndjson"})
        if st in (200, 206):
            found = set()
            for line in txt.strip().split("\n"):
                if not line: continue
                try:
                    obj = json.loads(line)
                    found.update(self._f([obj.get("obj", {}).get("rrname", "").rstrip(".")]))
                except Exception: pass
            return found, "dnsdb", "ok"
        await self._check_dead("dnsdb", st, k)
        return set(), "dnsdb", f"HTTP_{st}"

    async def fofa(self, s):
        if self.dead.is_dead("fofa"): return set(), "fofa", "dead"
        cred = self.keys.get("fofa")
        if not isinstance(cred, dict): return set(), "fofa", "no_key"
        k, em = cred.get("key", ""), cred.get("email", "")
        if not k: return set(), "fofa", "no_key"
        qb64 = base64.b64encode(f'domain="{self.root}"'.encode()).decode()
        params = {"key": k, "qbase64": qb64, "size": 10000, "fields": "host"}
        if em: params["email"] = em
        st, d = await self._get(s, "https://fofa.info/api/v1/search/all", params=params)
        if st == 200 and isinstance(d, dict):
            found = set()
            for row in d.get("results", []):
                host = row[0] if isinstance(row, list) else row
                host = re.sub(r'^https?://', '', str(host)).split("/")[0].split(":")[0]
                found.update(self._f([host]))
            return found, "fofa", "ok"
        await self._check_dead("fofa", st, cred)
        return set(), "fofa", f"HTTP_{st}"

    async def github(self, s):
        if self.dead.is_dead("github"): return set(), "github", "dead"
        k = self.keys.get("github", "")
        if not k: return set(), "github", "no_key"
        found = set()
        hdrs = {"Authorization": f"token {k}",
                "Accept": "application/vnd.github.v3.text-match+json"}
        last = 0
        for q in [f'"{self.root}"']:
            st, d = await self._get(s, "https://api.github.com/search/code",
                params={"q": q, "per_page": 100}, headers=hdrs)
            last = st
            if st == 200 and isinstance(d, dict):
                for item in d.get("items", []):
                    for tm in item.get("text_matches", []):
                        for m in re.findall(
                            r'([a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)*\.' +
                            re.escape(self.root) + r')',
                            tm.get("fragment", "")):
                            found.update(self._f([m]))
            await asyncio.sleep(1)
        if last == 200: return found, "github", "ok"
        await self._check_dead("github", last, k)
        return found, "github", f"HTTP_{last}"

    async def hunter_io(self, s):
        if self.dead.is_dead("hunter"): return set(), "hunter", "dead"
        k = self.keys.get("hunter", "")
        if not k: return set(), "hunter", "no_key"
        st, d = await self._get(s,
            f"https://api.hunter.io/v2/domain-search?domain={self.root}&api_key={k}&limit=100")
        if st == 200 and isinstance(d, dict):
            found = set()
            for email in d.get("data", {}).get("emails", []):
                val = email.get("value", "")
                if "@" in val: found.update(self._f([val.split("@")[-1].lower()]))
                for src in email.get("sources", []):
                    found.update(self._f([src.get("domain", "").lower()]))
            return found, "hunter", "ok"
        if st == 400:
            st2, d2 = await self._get(s,
                f"https://api.hunter.io/v2/domain-search?domain={self.root}&api_key={k}")
            if st2 == 200 and isinstance(d2, dict):
                found = set()
                for email in d2.get("data", {}).get("emails", []):
                    val = email.get("value", "")
                    if "@" in val: found.update(self._f([val.split("@")[-1].lower()]))
                return found, "hunter", "ok"
            await self._check_dead("hunter", st2, k)
            return set(), "hunter", f"HTTP_{st2}"
        await self._check_dead("hunter", st, k)
        return set(), "hunter", f"HTTP_{st}"

    async def intelx(self, s):
        if self.dead.is_dead("intelx"): return set(), "intelx", "dead"
        k = self.keys.get("intelx", "")
        if not k: return set(), "intelx", "no_key"
        found = set()
        st, d = await self._post(s, "https://2.intelx.io/intelligent/search",
            headers={"x-key": k, "Content-Type": "application/json"},
            json={"term": self.root, "maxresults": 1000, "media": 0,
                  "sort": 4, "terminate": []})
        if st == 200 and isinstance(d, dict):
            sid = d.get("id", "")
            if sid:
                await asyncio.sleep(3)
                st2, d2 = await self._get(s,
                    "https://2.intelx.io/intelligent/search/result",
                    params={"id": sid, "limit": 1000}, headers={"x-key": k})
                if isinstance(d2, dict):
                    for rec in d2.get("records", []):
                        found.update(self._f([rec.get("name", "")]))
            return found, "intelx", "ok"
        await self._check_dead("intelx", st, k)
        return set(), "intelx", f"HTTP_{st}"

    async def securitytrails(self, s):
        if self.dead.is_dead("securitytrails"): return set(), "securitytrails", "dead"
        k = self.keys.get("securitytrails", "")
        if not k: return set(), "securitytrails", "no_key"
        st, d = await self._get(s,
            f"https://api.securitytrails.com/v1/domain/{self.root}/subdomains",
            params={"children_only": "false", "include_inactive": "true"},
            headers={"APIKEY": k})
        if st == 200 and isinstance(d, dict):
            return self._f([f"{x}.{self.root}" for x in d.get("subdomains", [])]), "securitytrails", "ok"
        await self._check_dead("securitytrails", st, k)
        return set(), "securitytrails", f"HTTP_{st}"

    async def shodan(self, s):
        if self.dead.is_dead("shodan"): return set(), "shodan", "dead"
        k = self.keys.get("shodan", "")
        if not k: return set(), "shodan", "no_key"
        st, d = await self._get(s, f"https://api.shodan.io/dns/domain/{self.root}",
            params={"key": k})
        if st == 200 and isinstance(d, dict):
            return self._f([f"{x}.{self.root}" for x in d.get("subdomains", [])]), "shodan", "ok"
        await self._check_dead("shodan", st, k)
        return set(), "shodan", f"HTTP_{st}"

    async def virustotal(self, s):
        if self.dead.is_dead("virustotal"): return set(), "virustotal", "dead"
        k = self.keys.get("virustotal", "")
        if not k: return set(), "virustotal", "no_key"
        found = set()
        url = f"https://www.virustotal.com/api/v3/domains/{self.root}/subdomains?limit=40"
        last = 0
        for _ in range(15):
            st, d = await self._get(s, url, headers={"x-apikey": k})
            last = st
            if st != 200: break
            for item in d.get("data", []):
                found.update(self._f([item.get("id", "")]))
            url = d.get("links", {}).get("next", "")
            if not url: break
        if last == 200: return found, "virustotal", "ok"
        await self._check_dead("virustotal", last, k)
        return found, "virustotal", f"HTTP_{last}"

    async def whoisxmlapi(self, s):
        if self.dead.is_dead("whoisxmlapi"): return set(), "whoisxmlapi", "dead"
        k = self.keys.get("whoisxmlapi", "")
        if not k: return set(), "whoisxmlapi", "no_key"
        st, d = await self._get(s, "https://subdomains.whoisxmlapi.com/api/v1",
            params={"apiKey": k, "domainName": self.root})
        if st == 200 and isinstance(d, dict):
            recs = d.get("result", {}).get("records", [])
            return self._f([r.get("domain", "") for r in recs]), "whoisxmlapi", "ok"
        await self._check_dead("whoisxmlapi", st, k)
        return set(), "whoisxmlapi", f"HTTP_{st}"

    async def builtwith(self, s):
        if self.dead.is_dead("builtwith"): return set(), "builtwith", "dead"
        k = self.keys.get("builtwith", "")
        if not k: return set(), "builtwith", "no_key"
        st, d = await self._get(s, "https://api.builtwith.com/v21/api.json",
            params={"KEY": k, "LOOKUP": self.root})
        if st == 200 and isinstance(d, dict):
            found = set()
            for result in d.get("Results", []):
                for path in result.get("Result", {}).get("Paths", []):
                    sub = path.get("SubDomain", "")
                    if sub:
                        found.update(self._f([f"{sub}.{self.root}"]))
                    domain = path.get("Domain", "")
                    if domain:
                        found.update(self._f([domain]))
            return found, "builtwith", "ok"
        await self._check_dead("builtwith", st, k)
        return set(), "builtwith", f"HTTP_{st}"

    async def fullhunt(self, s):
        if self.dead.is_dead("fullhunt"): return set(), "fullhunt", "dead"
        k = self.keys.get("fullhunt", "")
        if not k: return set(), "fullhunt", "no_key"
        st, d = await self._get(s,
            f"https://fullhunt.io/api/v1/domain/{self.root}/subdomains",
            headers={"X-API-KEY": k})
        if st == 200 and isinstance(d, dict):
            return self._f(d.get("hosts", [])), "fullhunt", "ok"
        await self._check_dead("fullhunt", st, k)
        return set(), "fullhunt", f"HTTP_{st}"

    async def leakix(self, s):
        if self.dead.is_dead("leakix"): return set(), "leakix", "dead"
        k = self.keys.get("leakix", "")
        if not k: return set(), "leakix", "no_key"
        st, d = await self._get(s,
            f"https://leakix.net/api/subdomains/{self.root}",
            headers={"api-key": k, "Accept": "application/json"})
        if st == 200 and isinstance(d, list):
            found = set()
            for entry in d:
                if isinstance(entry, dict):
                    sub = entry.get("subdomain", "") or entry.get("host", "")
                    if sub:
                        found.update(self._f([sub]))
            return found, "leakix", "ok"
        await self._check_dead("leakix", st, k)
        return set(), "leakix", f"HTTP_{st}"

    async def netlas(self, s):
        if self.dead.is_dead("netlas"): return set(), "netlas", "dead"
        k = self.keys.get("netlas", "")
        if not k: return set(), "netlas", "no_key"
        found = set()
        last = 0
        for page in range(10):
            st, d = await self._get(s,
                "https://app.netlas.io/api/domains/",
                params={"q": f"domain:*.{self.root}",
                        "fields": "domain",
                        "source_type": "include",
                        "start": page * 100},
                headers={"X-API-Key": k, "Accept": "application/json"})
            last = st
            if st != 200 or not isinstance(d, dict):
                break
            items = d.get("items", [])
            if not items:
                break
            for item in items:
                domain = item.get("data", {}).get("domain", "")
                if domain:
                    found.update(self._f([domain]))
            if len(items) < 100:
                break
        if last == 200:
            return found, "netlas", "ok"
        await self._check_dead("netlas", last, k)
        return found, "netlas", f"HTTP_{last}"

    async def redhuntlabs(self, s):
        if self.dead.is_dead("redhuntlabs"): return set(), "redhuntlabs", "dead"
        k = self.keys.get("redhuntlabs", "")
        if not k: return set(), "redhuntlabs", "no_key"
        return set(), "redhuntlabs", "endpoint_retired"

    async def crtsh(self, s):
        found = set()
        for url in [f"https://crt.sh/?q=%.{self.root}&output=json",
                    f"https://crt.sh/?q=%.%.{self.root}&output=json"]:
            st, d = await self._get(s, url)
            if st == 200 and isinstance(d, list):
                for e in d:
                    for n in e.get("name_value", "").split("\n"):
                        found.update(self._f([n.strip()]))
        return found, "crtsh", "ok"

    async def hackertarget(self, s):
        st, txt = await self._get_text(s, f"https://api.hackertarget.com/hostsearch/?q={self.root}")
        found = set()
        for line in txt.strip().split("\n"):
            if "," in line: found.update(self._f([line.split(",")[0].strip()]))
        return found, "hackertarget", "ok"

    async def wayback(self, s):
        st, txt = await self._get_text(s,
            f"http://web.archive.org/cdx/search/cdx?url=*.{self.root}/*"
            f"&output=text&fl=original&collapse=urlkey&limit=50000")
        found = set()
        for line in txt.strip().split("\n"):
            m = re.match(r'https?://([a-zA-Z0-9\-\.]+)', line)
            if m: found.update(self._f([m.group(1).rstrip(".")]))
        return found, "wayback", "ok"

    async def urlscan(self, s):
        st, d = await self._get(s, f"https://urlscan.io/api/v1/search/?q=domain:{self.root}&size=10000")
        found = set()
        if st == 200 and isinstance(d, dict):
            for r in d.get("results", []):
                found.update(self._f([r.get("page", {}).get("domain", "")]))
        return found, "urlscan", "ok"

    async def alienvault(self, s):
        st, d = await self._get(s,
            f"https://otx.alienvault.com/api/v1/indicators/domain/{self.root}/passive_dns")
        found = set()
        if st == 200 and isinstance(d, dict):
            for e in d.get("passive_dns", []):
                found.update(self._f([e.get("hostname", "")]))
        return found, "alienvault", "ok"

    async def rapiddns(self, s):
        st, txt = await self._get_text(s, f"https://rapiddns.io/subdomain/{self.root}?full=1",
            headers={"User-Agent": "Mozilla/5.0"})
        found = self._f(re.findall(r'<td>([a-zA-Z0-9\-\.]+\.' + re.escape(self.root) + r')</td>', txt))
        return found, "rapiddns", "ok"

    async def run_all(self, s):
        tasks = [self.crtsh(s), self.hackertarget(s), self.wayback(s),
                 self.urlscan(s), self.alienvault(s), self.rapiddns(s),
                 self.bevigil(s), self.binaryedge(s), self.censys(s),
                 self.certspotter(s), self.chaos(s), self.dnsdb(s),
                 self.fofa(s), self.github(s), self.hunter_io(s),
                 self.intelx(s), self.securitytrails(s), self.shodan(s),
                 self.virustotal(s), self.whoisxmlapi(s),
                 self.builtwith(s), self.fullhunt(s), self.leakix(s),
                 self.netlas(s), self.redhuntlabs(s)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        combined = set(); stats = {}
        for r in results:
            if isinstance(r, tuple) and len(r) == 3:
                found, name, status = r
                stats[name] = (len(found), status)
                combined.update(found)
        return combined, stats

async def test_keys(keys):
    test_domain = "google.com"
    print(f"\n{'═'*70}")
    print(f"  API KEY VALIDATION — testing against {test_domain}")
    print(f"{'═'*70}")
    print(f"  {'Source':<18} {'Status'}")
    print(f"  {'─'*18} {'─'*48}")
    dead = DeadKey()
    conn = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=conn) as s:
        src = APISources(keys, test_domain, dead)
        named = [(n, getattr(src, n if n != "hunter" else "hunter_io")(s))
                 for n in ["bevigil","binaryedge","censys","certspotter","chaos",
                           "dnsdb","fofa","github","hunter","intelx",
                           "securitytrails","shodan","virustotal","whoisxmlapi",
                           "builtwith","fullhunt","leakix","netlas","redhuntlabs"]]
        results = await asyncio.gather(*[t for _, t in named], return_exceptions=True)
        working, broken = [], []
        for (name, _), result in zip(named, results):
            if isinstance(result, Exception):
                print(f"  {name:<18} ❌ EXCEPTION: {str(result)[:48]}")
                broken.append(name); continue
            found, _, stat = result
            if stat == "no_key": print(f"  {name:<18} ⬜ NO KEY")
            elif stat == "ok":
                print(f"  {name:<18} ✅ WORKING  ({len(found)} results)")
                working.append(name)
            elif "401" in stat:
                print(f"  {name:<18} ❌ AUTH FAILED  ({stat})"); broken.append(name)
            elif "403" in stat:
                print(f"  {name:<18} ❌ FORBIDDEN  ({stat})"); broken.append(name)
            elif "429" in stat:
                print(f"  {name:<18} ❌ RATE LIMITED  ({stat})"); broken.append(name)
            elif "404" in stat:
                print(f"  {name:<18} ✅ KEY OK  (domain not indexed)")
                working.append(name)
            else:
                print(f"  {name:<18} ⚠️  {stat}")
    print(f"\n{'═'*70}")
    print(f"  ✅ Working : {len(working):>2}  →  {', '.join(working) or 'none'}")
    print(f"  ❌ Failed  : {len(broken):>2}  →  {', '.join(broken) or 'none'}")
    print(f"{'═'*70}\n")
    return working, broken

import shutil
import asyncio.subprocess

EXTERNAL_TOOLS = {
    "subfinder": {
        "cmd": ["subfinder", "-d", "{domain}", "-all", "-silent",
                "-o", "{outfile}"],
        "parser": "lines",
        "timeout": 600,
    },
    "subdominator": {
        "cmd": ["subdominator", "-d", "{domain}", "-o", "{outfile}"],
        "parser": "lines",
        "timeout": 600,
    },
    "assetfinder": {
        "cmd": ["assetfinder", "--subs-only", "{domain}"],
        "parser": "stdout_lines",
        "timeout": 360,
    },
    "amass": {
        "cmd": ["amass", "enum", "-passive", "-d", "{domain}",
                "-o", "{outfile}"],
        "parser": "lines",
        "timeout": 300,
    },
    "katana": {
        "cmd": ["katana", "-u", "https://{domain}", "-jc", "-d", "3",
                "-silent", "-o", "{outfile}"],
        "parser": "urls",
        "timeout": 600,
    },
    "findomain": {
        "cmd": ["findomain", "-t", "{domain}", "-q", "-u", "{outfile}"],
        "parser": "lines",
        "timeout": 600,
    },
    "sublist3r": {
        "cmd": ["sublist3r", "-d", "{domain}", "-o", "{outfile}"],
        "parser": "lines",
        "timeout": 600,
    },
    "bbot": {
        "cmd": ["bbot", "-t", "{domain}", "-p", "subdomain-enum",
                "-y", "-s", "-o", "{outdir}"],
        "parser": "bbot",
        "timeout": 600,
    },
    "puredns": {
        "cmd": ["puredns", "bruteforce", "{wordlist}", "{domain}",
                "-r", "{resolvers}", "-q", "-w", "{outfile}"],
        "parser": "lines",
        "timeout": 300,
    },
}

def _which(tool):
    """Return tool path if installed, else None."""
    return shutil.which(tool)

_LIVE_PGIDS = set()

def terminate_all_tools():
    """Group-kill every external-tool process group still registered. Returns how many were
    signalled. Idempotent and safe to call from a signal handler or atexit."""
    import signal as _signal
    n = 0
    for pgid in list(_LIVE_PGIDS):
        try:
            os.killpg(pgid, _signal.SIGKILL)
            n += 1
        except Exception:
            pass
        _LIVE_PGIDS.discard(pgid)
    return n

async def _run_subprocess(cmd_list, timeout, pid_callback=None, stdout_cap=None):
    """Run a subprocess with timeout. Returns (returncode, stdout, stderr).

    Critical: on timeout, we need to preserve any output the tool already
    produced. Three protections:
      1. preexec_fn=os.setsid so we can group-kill (handles tools that fork
         worker pools holding pipes open after main process dies)
      2. Read stdout/stderr incrementally during execution into buffers, so
         timeout doesn't drop already-received data
      3. After SIGKILL, give the OS a grace period before reading files —
         tools usually flush to disk on shutdown

    If pid_callback is given, it's called with the spawned PID once available,
    so callers can poll /proc/<pid> for liveness signals.
    stdout_cap: max bytes to retain from stdout/stderr (None = unlimited).
    """
    import signal
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    _pgid = None

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_list,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            preexec_fn=os.setsid,
        )
        try:
            _pgid = os.getpgid(proc.pid)
            _LIVE_PGIDS.add(_pgid)
        except Exception:
            pass
        if pid_callback is not None:
            try: pid_callback(proc.pid)
            except Exception: pass

        async def drain(stream, buf):
            """Read from a stream into a buffer until EOF or cap."""
            try:
                while True:
                    chunk = await stream.read(8192)
                    if not chunk:
                        break
                    if stdout_cap is not None:
                        if len(buf) >= stdout_cap:
                            break
                        room = stdout_cap - len(buf)
                        if len(chunk) > room:
                            buf.extend(chunk[:room])
                            break
                    buf.extend(chunk)
            except Exception:
                pass

        out_task = asyncio.create_task(drain(proc.stdout, stdout_buf))
        err_task = asyncio.create_task(drain(proc.stderr, stderr_buf))

        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
            await asyncio.gather(out_task, err_task, return_exceptions=True)
            return proc.returncode, \
                   stdout_buf.decode("utf-8", errors="ignore"), \
                   stderr_buf.decode("utf-8", errors="ignore")
        except asyncio.TimeoutError:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try: proc.kill()
                except Exception: pass

            await asyncio.sleep(1.0)

            try:
                await asyncio.wait_for(
                    asyncio.gather(out_task, err_task, return_exceptions=True),
                    timeout=5)
            except Exception:
                out_task.cancel(); err_task.cancel()
                try:
                    await asyncio.gather(out_task, err_task, return_exceptions=True)
                except Exception:
                    pass

            try:
                await asyncio.wait_for(proc.wait(), timeout=2)
            except Exception:
                pass

            return -1, \
                   stdout_buf.decode("utf-8", errors="ignore"), \
                   (stderr_buf.decode("utf-8", errors="ignore") +
                    f"\n[Timed out after {timeout}s — group-killed]")
    except FileNotFoundError:
        return -2, "", "Tool not found"
    except Exception as e:
        return -3, "", str(e)[:120]
    finally:
        if _pgid is not None:
            _LIVE_PGIDS.discard(_pgid)

def _read_text_capped(path, cap=None):
    """Read a text file, optionally truncating to cap bytes."""
    try:
        with open(path, "rb") as f:
            data = f.read(cap) if cap else f.read()
        return data.decode("utf-8", errors="ignore")
    except Exception:
        return ""

def _parse_tool_output(parser_type, content, root):
    """Extract subdomains from tool output based on parser type."""
    found = set()
    root_lower = root.lower()
    if parser_type in ("lines", "stdout_lines"):
        for line in content.split("\n"):
            line = line.strip().lower().lstrip("*.")
            if line and (line == root_lower or line.endswith(f".{root_lower}")):
                found.add(line)
    elif parser_type == "urls":
        for line in content.split("\n"):
            line = line.strip()
            m = re.match(r'https?://([a-zA-Z0-9\-\._]+)', line)
            if m:
                host = m.group(1).lower().rstrip(".")
                if host == root_lower or host.endswith(f".{root_lower}"):
                    found.add(host)
    elif parser_type == "bbot":
        for line in content.split("\n"):
            parts = line.split("\t")
            for p in parts:
                p = p.strip().lower().lstrip("*.")
                if p == root_lower or p.endswith(f".{root_lower}"):
                    found.add(p)
                    break
    return found

async def run_external_tools(root, wordlist_path, work_dir, log_fn, enabled_tools=None,
                             mem_profile=None):
    """
    Run every available external tool in parallel against `root`.
    Returns a set of discovered subdomains (unverified — they get DNS-checked
    later in verify_batch).

    enabled_tools: list of tool names to run; None = all available.
    """
    if enabled_tools is None:
        enabled_tools = list(EXTERNAL_TOOLS.keys())

    available = []
    missing = []
    for tool in enabled_tools:
        if tool not in EXTERNAL_TOOLS:
            continue
        if _which(tool):
            available.append(tool)
        else:
            missing.append(tool)

    if missing:
        log_fn(f"External tools not installed (skipping): {', '.join(missing)}", "  ")
    if not available:
        log_fn("No external tools available — skipping Phase 0", "⏭️ ")
        return set(), {}

    log_fn(f"Running {len(available)} external tool(s): {', '.join(available)}", "🔧")

    profile = mem_profile or {}
    stdout_cap = profile.get("subprocess_stdout_cap")
    tool_parallel = profile.get("external_tool_parallel", 0) or len(available)
    tool_sem = asyncio.Semaphore(tool_parallel)

    os.makedirs(work_dir, exist_ok=True)

    resolvers_path = os.path.join(work_dir, "resolvers.txt")
    if "puredns" in available and not os.path.exists(resolvers_path):
        with open(resolvers_path, "w") as f:
            f.write("\n".join(DNS_SERVERS) + "\n")

    if "puredns" in available and not (wordlist_path and os.path.exists(wordlist_path)):
        log_fn("puredns needs a wordlist file — skipping", "  ")
        available.remove("puredns")

    progress = {}

    def tool_outpath(tool_name, outfile, outdir):
        """Return the file path the tool writes to (so we can stat it for progress)."""
        if EXTERNAL_TOOLS[tool_name]["parser"] == "bbot":
            return os.path.join(outdir, "output.txt")
        return outfile

    def _count_lines_safe(path):
        """Count lines in a file, returning 0 if can't read."""
        try:
            with open(path, "rb") as f:
                return sum(1 for _ in f)
        except Exception:
            return 0

    def _proc_cpu_ticks(pid):
        """Read /proc/<pid>/stat → utime+stime (total CPU ticks consumed).
        Returns None if the process is gone or we can't read."""
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                data = f.read().decode("ascii", errors="ignore")
            rparen = data.rfind(")")
            fields = data[rparen + 2:].split()
            utime = int(fields[11])
            stime = int(fields[12])
            return utime + stime
        except Exception:
            return None

    def _children_count(pid):
        """Count direct children + threads of a process (recursively via /proc)."""
        try:
            threads = len(os.listdir(f"/proc/{pid}/task"))
        except Exception:
            threads = 0
        children = 0
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit(): continue
                try:
                    with open(f"/proc/{entry}/stat", "rb") as f:
                        data = f.read().decode("ascii", errors="ignore")
                    rparen = data.rfind(")")
                    fields = data[rparen + 2:].split()
                    ppid = int(fields[1])
                    if ppid == pid:
                        children += 1
                except Exception:
                    pass
        except Exception:
            pass
        return threads, children

    async def run_tool(tool_name):
        async with tool_sem:
            conf = EXTERNAL_TOOLS[tool_name]
            outfile = os.path.join(work_dir, f"{tool_name}_{root.replace('.','_')}.txt")
            outdir = os.path.join(work_dir, f"{tool_name}_{root.replace('.','_')}_dir")

            cmd = []
            for arg in conf["cmd"]:
                cmd.append(arg.format(
                    domain=root,
                    outfile=outfile,
                    outdir=outdir,
                    wordlist=wordlist_path or "",
                    resolvers=resolvers_path,
                ))

            log_fn(f"  ▶  {tool_name:<14} starting (timeout {conf['timeout']}s)", "  ")
            t0 = time.time()
            progress[tool_name] = {
                "start": t0,
                "outpath": tool_outpath(tool_name, outfile, outdir),
                "last_size": 0,
                "last_change_time": t0,
                "last_cpu_ticks": None,
                "last_cpu_change_time": t0,
                "pid": None,
                "status": "running",
            }

            def _record_pid(pid):
                progress[tool_name]["pid"] = pid

            rc, stdout, stderr = await _run_subprocess(
                cmd, conf["timeout"], pid_callback=_record_pid, stdout_cap=stdout_cap)
            elapsed = time.time() - t0
            progress[tool_name]["status"] = "done"

            content = stdout
            file_cap = stdout_cap
            if conf["parser"] == "bbot":
                bbot_out = os.path.join(outdir, "output.txt")
                if os.path.exists(bbot_out):
                    content = _read_text_capped(bbot_out, file_cap)
            elif conf["parser"] in ("lines", "urls") and os.path.exists(outfile):
                content = _read_text_capped(outfile, file_cap)

            found = _parse_tool_output(conf["parser"], content, root)

            return tool_name, found, rc, elapsed, stderr[:120] if rc != 0 else ""

    async def heartbeat():
        try:
            while True:
                await asyncio.sleep(30)
                running = [(n, p) for n, p in progress.items() if p["status"] == "running"]
                if not running:
                    continue
                now = time.time()
                lines = []
                for name, info in sorted(running):
                    elapsed = int(now - info["start"])
                    mm, ss = divmod(elapsed, 60)

                    cur_size = 0
                    try:
                        if os.path.exists(info["outpath"]):
                            cur_size = os.path.getsize(info["outpath"])
                    except Exception:
                        pass
                    file_growing = cur_size > info["last_size"]
                    if file_growing:
                        info["last_size"] = cur_size
                        info["last_change_time"] = now

                    pid = info.get("pid")
                    cpu_active = False
                    n_children = 0
                    n_threads = 0
                    proc_alive = False
                    if pid is not None:
                        ticks = _proc_cpu_ticks(pid)
                        if ticks is not None:
                            proc_alive = True
                            last = info["last_cpu_ticks"]
                            if last is not None and ticks > last:
                                cpu_active = True
                                info["last_cpu_change_time"] = now
                            info["last_cpu_ticks"] = ticks
                            try:
                                n_threads, n_children = _children_count(pid)
                            except Exception:
                                pass

                    if file_growing:
                        line_count = _count_lines_safe(info["outpath"])
                        status_icon = "📝"
                        status_text = f"{line_count} lines, output growing"
                    elif cpu_active and n_children > 0:
                        status_icon = "⚙️ "
                        status_text = f"working ({n_children} children, {n_threads} threads)"
                    elif cpu_active:
                        status_icon = "⚙️ "
                        status_text = f"working (CPU active, no file growth yet)"
                    elif proc_alive and n_children > 0:
                        status_icon = "⚙️ "
                        status_text = f"workers active ({n_children} child procs)"
                    elif proc_alive:
                        idle_cpu_min = (now - info["last_cpu_change_time"]) / 60
                        idle_file_min = (now - info["last_change_time"]) / 60
                        idle_min = min(idle_cpu_min, idle_file_min)
                        if idle_min < 2:
                            status_icon = "⏳"
                            status_text = "idle (waiting on I/O)"
                        elif idle_min < 10:
                            status_icon = "⏳"
                            status_text = f"idle {idle_min:.0f}min (still alive)"
                        else:
                            status_icon = "⚠️ "
                            status_text = f"idle {idle_min:.0f}min — may be stuck"
                    elif pid is None:
                        status_icon = "⏳"
                        status_text = "starting"
                    else:
                        status_icon = "⏳"
                        status_text = "process exiting"

                    lines.append(f"  {status_icon} {name:<14} {mm:>3}m{ss:02d}s  {status_text}")
                log_fn(f"[Phase 0 heartbeat] {len(running)} tool(s) still running:", "💓")
                for line in lines:
                    log_fn(line, "  ")
        except asyncio.CancelledError:
            pass

    hb_task = asyncio.create_task(heartbeat())
    try:
        results = await asyncio.gather(
            *[run_tool(t) for t in available], return_exceptions=True)
    finally:
        hb_task.cancel()
        try: await hb_task
        except Exception: pass

    all_found = set()
    per_tool_stats = {}
    for r in results:
        if isinstance(r, Exception):
            continue
        tool_name, found, rc, elapsed, err = r
        per_tool_stats[tool_name] = {
            "count": len(found),
            "rc": rc,
            "elapsed": round(elapsed, 1),
        }
        if rc == 0:
            log_fn(f"✅ {tool_name:<14} {len(found):>5} subs  ({elapsed:.0f}s)", "  ")
        elif rc == -1:
            if len(found) > 0:
                log_fn(f"⏱️  {tool_name:<14} {len(found):>5} subs (partial — TIMEOUT @ {elapsed:.0f}s)", "  ")
            else:
                log_fn(f"⏱️  {tool_name:<14} TIMEOUT  ({elapsed:.0f}s, no output)", "  ")
        elif len(found) > 0:
            log_fn(f"⚠️  {tool_name:<14} {len(found):>5} subs (rc={rc}, partial)", "  ")
        else:
            log_fn(f"⚠️  {tool_name:<14} rc={rc}  {err[:50]}", "  ")
        all_found.update(found)

    log_fn(f"Phase 0 total unique candidates: {len(all_found):,}", "📋")
    return all_found, per_tool_stats

class TargetLogger:
    """Per-target log buffer. Replaces print() inside scan code paths."""

    def __init__(self, target):
        self.target = target
        self.buf = io.StringIO()
        self.t0 = time.time()
        self.lines = 0
        self._lock = asyncio.Lock() if False else None

    def log(self, msg, icon="🔍"):
        """Phase-tagged log line. Mirrors SubdomainHunter.log format."""
        line = f"[{time.time() - self.t0:7.1f}s] {icon}  {msg}\n"
        self.buf.write(line)
        self.lines += 1

    def raw(self, msg):
        """Write without timestamp/icon prefix (for banner blocks etc)."""
        self.buf.write(msg)
        if not msg.endswith("\n"):
            self.buf.write("\n")
        self.lines += 1

    def get(self):
        return self.buf.getvalue()

    def last_line(self, maxlen=90):
        """Return the most recent non-empty log line (for heartbeat preview)."""
        content = self.buf.getvalue()
        if not content:
            return ""
        for line in reversed(content.strip().split("\n")):
            line = line.strip()
            if line:
                return line[:maxlen]
        return ""

class SubdomainHunter:
    def __init__(self, root, keys, dead, wordlist=None, max_depth=4,
                 concurrency=100, api_recon_max_depth=3,
                 max_subs_per_api_round=300, api_concurrency=20,
                 per_sub_timeout=90, deep_wordlist_size=10000, start_phase=1,
                 external_tools=None, wordlist_path=None, work_dir="/tmp/subhunter",
                 wildcard_detector=None, logger=None, mem_profile=None):
        profile = mem_profile or get_memory_profile()
        self.root = root; self.keys = keys; self.dead = dead
        self.wordlist = wordlist or BUILTIN_WORDS
        self.max_depth = max_depth; self.concurrency = concurrency
        self.api_recon_max_depth = api_recon_max_depth
        self.max_subs_per_api_round = max_subs_per_api_round
        self.api_concurrency = api_concurrency
        self.per_sub_timeout = per_sub_timeout
        self.deep_wordlist_size = deep_wordlist_size
        self.start_phase = start_phase
        self.slab_size = profile.get("slab_size", 5000)
        self.brute_chunk = profile.get("brute_chunk", 50000)
        self.http_connector_limit = profile.get("http_connector_limit", 200)
        self.mem_profile = profile
        self.external_tools = external_tools
        self.wordlist_path = wordlist_path
        self.work_dir = work_dir
        self.wildcard = wildcard_detector or WildcardDetector()
        self.found = set()
        self.checked = set()
        self.observed = set()
        self.non_routable_filtered = 0
        self.observed_sources = defaultdict(set)
        self.sem = asyncio.Semaphore(concurrency)
        self.t0 = time.time(); self.source_stats = {}
        self.external_stats = {}
        self.logger = logger or TargetLogger(root)
        self.current_phase = "?"
        self.phase5_limit = 500

    def log(self, msg, icon="🔍"):
        self.logger.log(msg, icon)

    def on_found(self, sub):
        if sub not in self.found:
            self.found.add(sub)
            self.log(f"FOUND [{self.current_phase}/L{self.depth_of(sub)}] {sub}", "✅")

    def depth_of(self, sub):
        if sub == self.root: return 0
        return len(sub.replace(f".{self.root}", "").split("."))

    def record_observed(self, subs, source):
        """Record subs as observed from `source`. Doesn't imply they resolve."""
        for s in subs:
            if s and (s.endswith(f".{self.root}") or s == self.root):
                sl = s.lower()
                self.observed.add(sl)
                self.observed_sources[sl].add(source)

    async def verify_batch(self, candidates):
        """Resolve a batch of candidates with bounded memory.

        Memory safety: caps the number of asyncio Tasks alive at any moment
        to slab_size. Never materializes the full candidate list — streams
        from iterables (sets, lists, generators) in slabs.
        """
        SLAB_SIZE = self.slab_size
        new = set()
        suffix = f".{self.root}"
        slab = []
        progress = [0]
        last_logged = [0]

        async def chk(d):
            async with self.sem:
                if d in self.checked:
                    progress[0] += 1
                    return
                self.checked.add(d)
                answers = await resolve_with_answers(d)
                if answers:
                    if is_non_routable_answers(answers):
                        self.non_routable_filtered += 1
                        progress[0] += 1
                        return
                    if await self.wildcard.is_wildcard_response(d, answers):
                        progress[0] += 1
                        return
                    dl = d.lower()
                    self.observed.add(dl)
                    self.observed_sources[dl].add("dns_resolved")
                    self.on_found(d)
                    new.add(d)
                progress[0] += 1
                if progress[0] - last_logged[0] >= 5000:
                    last_logged[0] = progress[0]
                    self.log(f"  DNS progress: {progress[0]:,} checked — "
                             f"found {len(new)} "
                             f"(filtered {self.wildcard.filtered_count} wildcards, "
                             f"{self.non_routable_filtered} non-routable)", "  ")

        async def flush_slab():
            if not slab:
                return
            tasks = [asyncio.create_task(chk(d)) for d in slab]
            await asyncio.gather(*tasks, return_exceptions=True)
            slab.clear()

        for d in candidates:
            if d in self.checked:
                continue
            if not (d.endswith(suffix) or d == self.root):
                continue
            slab.append(d)
            if len(slab) >= SLAB_SIZE:
                await flush_slab()
        await flush_slab()
        return new

    async def brute_force(self, target, words):
        """Brute-force words under target without materializing the full cartesian product."""
        CHUNK = self.brute_chunk
        buf = []
        suffix = f".{target}"
        for w in words:
            cand = f"{w}{suffix}"
            if cand in self.checked:
                continue
            buf.append(cand)
            if len(buf) >= CHUNK:
                await self.verify_batch(buf)
                buf.clear()
        if buf:
            await self.verify_batch(buf)
            buf.clear()
        return self.found

    async def dns_walk(self, domain):
        extras = set()
        try:
            records = await get_dns_records(domain)
            for rtype in ["CNAME","MX","NS"]:
                for val in records.get(rtype, []):
                    parts = val.split()
                    if not parts: continue
                    host = parts[-1].rstrip(".").lower()
                    if host.endswith(f".{self.root}"): extras.add(host)
            for txt in records.get("TXT", []):
                for m in re.findall(r'([a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)*\.' +
                                    re.escape(self.root) + r')', txt):
                    extras.add(m.lower())
        except Exception: pass
        return extras

    def _extract_target_tokens(self, found_subs, min_len=3, max_len=40):
        """
        Mine tokens from a set of already-found subdomains.
        Splits each sub on . - _ and returns useful tokens for brute forcing
        OTHER subdomains. Filters out root domain parts, pure numerics, and
        too-short tokens.

        Example: from {"payzapp.hdfc.bank.in", "xpress-dev.hdfc.bank.in"}
                 returns {"payzapp", "xpress-dev", "xpress", "dev"}
        """
        root_parts = set(self.root.lower().split("."))
        common_skip = {"www", "com", "net", "org", "io", "co", "ai", "app",
                       "info", "biz", "dev", "test"}

        tokens = set()
        for sub in found_subs:
            if not sub:
                continue
            sub_part = sub.lower()
            if sub_part.endswith(f".{self.root}"):
                sub_part = sub_part[:-len(self.root) - 1]
            elif sub_part == self.root:
                continue

            for label in sub_part.split("."):
                if not label:
                    continue
                if min_len <= len(label) <= max_len and label not in root_parts:
                    if not label.isdigit():
                        tokens.add(label)

                for piece in re.split(r"[-_]", label):
                    piece = piece.strip()
                    if (min_len <= len(piece) <= max_len
                            and piece not in root_parts
                            and piece not in common_skip
                            and not piece.isdigit()
                            and re.match(r"^[a-z0-9]+$", piece)):
                        tokens.add(piece)
        return tokens

    def permutations_of(self, sub):
        parts = sub.replace(f".{self.root}", "").split(".")
        perms = set()

        target_tokens = list(self._extract_target_tokens(self.found))[:50]
        all_perm_words = list(PERMUTATION_WORDS) + target_tokens

        for w in all_perm_words:
            for p in parts:
                perms.add(f"{w}-{p}.{self.root}")
                perms.add(f"{p}-{w}.{self.root}")
                perms.add(f"{w}.{self.root}")
            perms.add(f"{w}.{sub}")
        for w in BUILTIN_WORDS[:80]:
            perms.add(f"{w}.{sub}")
        return perms

    async def run(self):
        conn = aiohttp.TCPConnector(limit=self.http_connector_limit, ssl=False)
        async with aiohttp.ClientSession(connector=conn) as s:
            api = APISources(self.keys, self.root, self.dead, logger=self.logger)

            self.log("─" * 55, "")
            self.current_phase = "WC"
            self.log("WILDCARD PROBE  ▸  detecting *.target wildcards", "🌀")
            self.log("─" * 55, "")
            await self.wildcard.probe(self.root, log_fn=self.log)

            if self.start_phase <= 0:
                self.log("─" * 55, "")
                self.current_phase = "P0"
                self.log("PHASE 0  ▸  External Recon Tools", "🔧")
                self.log("─" * 55, "")
                target_work_dir = os.path.join(self.work_dir, self.root.replace(".","_"))
                ext_found, ext_stats = await run_external_tools(
                    self.root,
                    wordlist_path=self.wordlist_path,
                    work_dir=target_work_dir,
                    log_fn=self.log,
                    enabled_tools=self.external_tools,
                    mem_profile=self.mem_profile,
                )
                self.external_stats = ext_stats
                self.record_observed(ext_found, "phase0_external_tools")
                if ext_found:
                    self.wildcard.mark_trusted(ext_found)
                    await self.verify_batch(ext_found)
            else:
                pass

            if self.start_phase <= 1:
                self.log("─" * 55, "")
                self.current_phase = "P1"
                self.log("PHASE 1  ▸  Passive Recon", "🌐")
                self.log("─" * 55, "")
                passive, stats = await api.run_all(s)
                self.source_stats = stats
                for name, (count, status) in sorted(stats.items()):
                    icon = {"ok":"✅","no_key":"⬜","dead":"💀"}.get(status, "⚠️ ")
                    self.log(f"{icon} {name:<18} {count:>5} candidates  [{status}]", "  ")
                self.log(f"Total unique candidates: {len(passive)}", "📋")
                self.record_observed(passive, "phase1_passive_apis")
                self.wildcard.mark_trusted(passive)
                await self.verify_batch(passive)
            else:
                self.log(f"⏭️  Skipping Phase 1", "")

            if self.start_phase <= 2:
                self.current_phase = "P2"
                self.log("PHASE 2  ▸  Zone Transfer (AXFR)", "📡")
                zt = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: zone_transfer_sync(self.root))
                if zt:
                    self.log(f"AXFR leaked {len(zt)} records! 🎯", "⚡")
                    self.record_observed(zt, "phase2_axfr")
                    await self.verify_batch(set(zt))
                else: self.log("AXFR blocked (expected)", "  ")

            if self.start_phase <= 3 and self.found:
                self.current_phase = "P2.5"
                self.log("PHASE 2.5  ▸  Target-aware wordlist generation", "🧠")
                target_tokens = self._extract_target_tokens(self.found)
                new_words = target_tokens - set(self.wordlist)
                if new_words:
                    self.log(f"Mined {len(target_tokens)} tokens from "
                             f"{len(self.found)} subs — {len(new_words)} new "
                             f"(target-specific)", "  ")
                    sample = sorted(new_words)[:10]
                    self.log(f"Sample: {', '.join(sample)}", "  ")
                    self.wordlist = list(new_words) + list(self.wordlist)
                else:
                    self.log(f"No new target-specific tokens found", "  ")

            if self.start_phase <= 3:
                self.current_phase = "P3"
                self.log(f"PHASE 3  ▸  Wordlist Brute ({len(self.wordlist):,} words)", "💪")
                await self.brute_force(self.root, self.wordlist)

            if self.start_phase <= 4:
                self.current_phase = "P4"
                self.log("PHASE 4  ▸  DNS Record Walking", "🕵️")
                extras = set()
                domains = list(self.found)
                walk_batch = max(50, min(200, self.concurrency // 5 or 50))
                walk_sem = asyncio.Semaphore(walk_batch)

                async def walk_one(d):
                    async with walk_sem:
                        return await self.dns_walk(d)

                for i in range(0, len(domains), walk_batch):
                    batch = domains[i:i + walk_batch]
                    for r in await asyncio.gather(
                            *[walk_one(d) for d in batch], return_exceptions=True):
                        if isinstance(r, set):
                            extras.update(r)
                await self.verify_batch(extras)

            self.current_phase = "P5"
            self.log(f"PHASE 5  ▸  Recursive Expansion (depth={self.max_depth})", "🔄")
            processed = set()
            for depth in range(1, self.max_depth + 1):
                to_expand = [d for d in self.found
                             if self.depth_of(d) == depth and d not in processed]
                if not to_expand:
                    self.log(f"No new subs at depth {depth} — stopping", "⏹️")
                    break
                self.log(f"Depth {depth}: expanding {len(to_expand):,} subs", "📐")

                probe_tasks = [self.wildcard.probe(sub, log_fn=self.log)
                               for sub in to_expand]
                await asyncio.gather(*probe_tasks, return_exceptions=True)

                all_perms = set()
                for sub in to_expand:
                    processed.add(sub)
                    all_perms.update(self.permutations_of(sub))
                fresh = {p for p in all_perms if p not in self.checked}
                self.log(f"Depth {depth}: verifying {len(fresh):,} permutations", "⚡")
                await self.verify_batch(fresh)

                if (depth <= self.api_recon_max_depth and
                        len(to_expand) <= self.max_subs_per_api_round):
                    self.log(f"Depth {depth}: per-sub APIs ({len(to_expand)} subs)", "🌐")
                    api_sem = asyncio.Semaphore(self.api_concurrency)
                    api_results = []
                    completed = [0]
                    recon_batch = max(10, min(50, self.api_concurrency * 2))

                    async def recon_one(sub):
                        async with api_sem:
                            try:
                                sub_api = APISources(self.keys, sub, self.dead, logger=self.logger)
                                sp, _ = await asyncio.wait_for(
                                    sub_api.run_all(s), timeout=self.per_sub_timeout)
                                api_results.extend(sp)
                            except Exception:
                                pass
                            completed[0] += 1
                            if completed[0] % 25 == 0 or completed[0] == len(to_expand):
                                self.log(f"  Depth {depth}: {completed[0]}/{len(to_expand)} subs", "  ")

                    for i in range(0, len(to_expand), recon_batch):
                        batch = to_expand[i:i + recon_batch]
                        await asyncio.gather(
                            *[recon_one(x) for x in batch], return_exceptions=True)
                    fresh = {p for p in api_results if p not in self.checked}
                    if fresh:
                        self.log(f"Depth {depth}: verifying {len(fresh):,} from APIs", "⚡")
                        await self.verify_batch(fresh)
                elif depth <= self.api_recon_max_depth:
                    self.log(f"Depth {depth}: SKIPPING per-sub APIs "
                             f"({len(to_expand)} > {self.max_subs_per_api_round})", "⚠️ ")

                if depth < self.max_depth:
                    sub_words = self.wordlist[:self.deep_wordlist_size]
                    expected = len(sub_words) * len(to_expand)
                    self.log(f"Depth {depth}: brute {len(sub_words)} words "
                             f"under {len(to_expand)} subs (~{expected:,} candidates)", "💪")
                    CHUNK = self.brute_chunk
                    buf = []
                    verified_total = 0
                    for sub in to_expand:
                        sub_suffix = f".{sub}"
                        for w in sub_words:
                            cand = w + sub_suffix
                            if cand in self.checked:
                                continue
                            buf.append(cand)
                            if len(buf) >= CHUNK:
                                await self.verify_batch(buf)
                                verified_total += len(buf)
                                buf.clear()
                    if buf:
                        await self.verify_batch(buf)
                        verified_total += len(buf)
                        buf.clear()
                    self.log(f"Depth {depth}: verified {verified_total:,} brute candidates", "⚡")

            self.log("─" * 55, "")
            self.log("─" * 55, "")
            wc_filtered = self.wildcard.filtered_count
            wc_active = sum(1 for fp in self.wildcard.fingerprints.values() if fp)
            nr_filtered = self.non_routable_filtered
            wc_trusted_collisions = self.wildcard.trusted_wildcard_collisions
            if wc_filtered or wc_active or nr_filtered:
                self.log(f"COMPLETE  ▸  {len(self.found)} subdomains found  "
                         f"(filtered {wc_filtered} wildcard FPs "
                         f"across {wc_active} wildcard zone(s), "
                         f"{nr_filtered} non-routable)", "🏁")
                if self.wildcard.filtered_examples:
                    self.log(f"  Wildcard examples filtered: "
                             f"{', '.join(self.wildcard.filtered_examples[:5])}", "  ")
                if wc_trusted_collisions:
                    self.log(f"  ⚠️  {wc_trusted_collisions} passive/external-sourced "
                             f"candidates ALSO matched a wildcard fingerprint and were "
                             f"dropped anyway: "
                             f"{', '.join(self.wildcard.trusted_collision_examples[:5])}", "  ")
            else:
                self.log(f"COMPLETE  ▸  {len(self.found)} subdomains found", "🏁")
            self.log("─" * 55, "")
        return self.found

def matches_scope(domain, patterns):
    if not patterns: return True
    domain = domain.lower().strip()
    for pat in patterns:
        pat = pat.lower().strip().lstrip("*.")
        if not pat: continue
        if domain == pat or domain.endswith(f".{pat}"): return True
    return False

async def scan_one_target(root, args, keys, dead, wordlist, scope, base_out, logger=None):
    """If `logger` is provided, all scan output is captured into that logger's
    buffer for later atomic display. If not (single-target mode), output goes
    to real stdout directly."""
    if logger is None:
        logger = TargetLogger(root or "unknown")
        real_stdout = sys.__stdout__
        _log_orig = logger.log
        def _log_tee(msg, icon="🔍"):
            _log_orig(msg, icon)
            real_stdout.write(f"[{time.time() - logger.t0:7.1f}s] {icon}  {msg}\n")
            real_stdout.flush()
        logger.log = _log_tee
        _raw_orig = logger.raw
        def _raw_tee(msg):
            _raw_orig(msg)
            real_stdout.write(msg if msg.endswith("\n") else msg + "\n")
            real_stdout.flush()
        logger.raw = _raw_tee

    if not root or "." not in root:
        logger.log(f"⚠️  Skipping invalid domain: {root!r}", "⚠️ ")
        return None, None
    target_dir = base_out
    if base_out:
        os.makedirs(target_dir, exist_ok=True)
    api_max = 0 if args.skip_deep_recon else args.api_recon_max_depth
    if args.start_phase > 1 and not args.import_file:
        logger.log(f"⚠️  --start-phase requires --import-file. Skipping {root}.", "⚠️ ")
        return None, None

    logger.raw(f"""
╔═══════════════════════════════════════════════════════════════════╗
║  Scanning : {root:<54}║
║  Output   : {(target_dir or 'cwd'):<54}║
╚═══════════════════════════════════════════════════════════════════╝
""")

    hunter = SubdomainHunter(
        root, keys, dead, wordlist=wordlist,
        max_depth=args.depth, concurrency=args.concurrency,
        api_recon_max_depth=api_max,
        max_subs_per_api_round=args.max_subs_per_round,
        api_concurrency=args.api_concurrency,
        per_sub_timeout=args.per_sub_timeout,
        deep_wordlist_size=args.deep_wordlist_size,
        start_phase=args.start_phase,
        external_tools=args.external_tools_list,
        wordlist_path=args.primary_wordlist_path,
        work_dir=args.work_dir,
        logger=logger,
        mem_profile=args.mem_profile)

    if args.import_file and os.path.exists(args.import_file):
        n = 0
        with open(args.import_file) as f:
            for line in f:
                sub = line.strip().lower()
                if sub.endswith(f".{root}") or sub == root:
                    hunter.found.add(sub); hunter.checked.add(sub); n += 1
        logger.log(f"📥 Imported {n} existing subdomains for {root}", "📥")

    found = await hunter.run()
    if scope:
        before = len(found)
        found = {f for f in found if matches_scope(f, scope)}
        if before - len(found):
            logger.log(f"🎯 Scope filter removed {before-len(found)}", "🎯")

    observed = set(hunter.observed)
    if scope:
        observed = {o for o in observed if matches_scope(o, scope)}

    sorted_reported = sorted(found)
    sorted_observed = sorted(observed)

    depth_map = defaultdict(list)
    for sub in sorted_reported:
        depth_map[hunter.depth_of(sub)].append(sub)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = root.replace(".", "_")
    out_txt = os.path.join(target_dir, f"{safe}_subdomains_{ts}.txt") if target_dir else f"{safe}_subdomains_{ts}.txt"
    out_json = out_txt.rsplit(".", 1)[0] + ".json"

    with open(out_txt, "w") as f:
        f.write(f"# {root}\n# {datetime.now().isoformat()}\n")
        f.write(f"# Total: {len(sorted_reported)}\n\n")
        f.writelines(sub + "\n" for sub in sorted_reported)

    with open(out_json, "w") as f:
        json.dump({
            "root_domain": root,
            "timestamp": datetime.now().isoformat(),
            "total": len(sorted_reported),
            "total_observed_including_filtered": len(sorted_observed),
            "by_depth": {str(k): v for k, v in sorted(depth_map.items())},
            "source_stats": {k: {"count": c, "status": s}
                             for k, (c, s) in hunter.source_stats.items()},
            "external_tool_stats": hunter.external_stats,
            "wildcard_stats": {
                "zones_probed": len(hunter.wildcard.fingerprints),
                "wildcards_detected": sum(1 for fp in hunter.wildcard.fingerprints.values() if fp),
                "false_positives_filtered": hunter.wildcard.filtered_count,
                "filtered_examples": hunter.wildcard.filtered_examples[:20],
                "trusted_source_wildcard_collisions": hunter.wildcard.trusted_wildcard_collisions,
                "trusted_collision_examples": hunter.wildcard.trusted_collision_examples[:20],
                "fingerprints": {parent: sorted(list(fp))
                                 for parent, fp in hunter.wildcard.fingerprints.items()
                                 if fp},
            },
            "subdomains": sorted_reported,
            "observed_all_candidates": sorted_observed,
            "observed_sources": {
                sub: sorted(list(hunter.observed_sources.get(sub, [])))
                for sub in sorted_reported
            },
        }, f, indent=2)

    banner_lines = [
        "",
        "╔═══════════════════════════════════════════════════════════════════╗",
        f"║   RESULTS — {root:<54}║",
        "╠═══════════════════════════════════════════════════════════════════╣",
        f"║   Total subdomains : {len(sorted_reported):<45}║",
    ]
    for d, subs in sorted(depth_map.items()):
        label = f"Level {d}"
        banner_lines.append(f"║   {label:<17} : {len(subs):<45}║")
    if hunter.wildcard.trusted_wildcard_collisions:
        label = "Trusted+wildcard"
        banner_lines.append(f"║   {label:<17} : {str(hunter.wildcard.trusted_wildcard_collisions)+' dropped (see JSON)':<45}║")
    banner_lines.append(f"║   TXT  : {out_txt[-57:]:<57}║")
    banner_lines.append(f"║   JSON : {out_json[-57:]:<57}║")
    banner_lines.append("╚═══════════════════════════════════════════════════════════════════╝")
    banner_lines.append("")
    logger.raw("\n".join(banner_lines))
    output_data = {
            "related_domains": {}
        }
    output_data["related_domains"][root] = {"subdomains": {}}
    for domain in sorted_reported:
        output_data["related_domains"][root]["subdomains"][domain] = {}
    with open(args.output_file, "w") as f:
        json.dump(output_data, f, indent=2)
    return len(sorted_reported), out_txt

async def main():
    p = argparse.ArgumentParser(
        description="Recursive Subdomain Hunter v4.7.11",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 subdomain_hunter.py target.com
  python3 subdomain_hunter.py --targets domains.txt --parallel-targets 3 --output-dir ./out/
  python3 subdomain_hunter.py target.com --import-file existing.txt --start-phase 5
  python3 subdomain_hunter.py --test-keys
""")
    p.add_argument("domain", nargs="?", default="")
    p.add_argument("--depth", type=int, default=2)
    p.add_argument("--concurrency", type=int, default=500)
    p.add_argument("--wordlist", default="")
    p.add_argument("--extra-wordlist", action="append", default=None)
    p.add_argument("--import-file", default="")
    p.add_argument("--output-dir", default="")
    p.add_argument("input_file", default="")
    p.add_argument("output_file", default="")
    p.add_argument("--scope", default="")
    p.add_argument("--parallel-targets", type=int, default=10,
                   help="Concurrent targets per chunk (default: 5). "
                        "When more than 50 targets given, they process in chunks of 50.")
    p.add_argument("--chunk-size", type=int, default=100,
                   help="Process this many targets per chunk before starting the next chunk "
                        "(default: 50). Each chunk runs --parallel-targets in parallel.")
    p.add_argument("--test-keys", action="store_true")
    p.add_argument("--keys-file", default="")
    p.add_argument("--skip-deep-recon", action="store_true")
    p.add_argument("--api-recon-max-depth", type=int, default=1)
    p.add_argument("--max-subs-per-round", type=int, default=50)
    p.add_argument("--api-concurrency", type=int, default=20)
    p.add_argument("--per-sub-timeout", type=int, default=15)
    p.add_argument("--deep-wordlist-size", type=int, default=1000)
    p.add_argument("--start-phase", type=int, default=0, choices=[0,1,2,3,4,5],
                   help="Skip earlier phases. Default 0 = run external tools first.")
    p.add_argument("--external-tools", default="",
                   help="Comma-separated list of external tools to run in Phase 0. "
                        "Default: all installed. Available: subfinder,subdominator,"
                        "assetfinder,amass,katana,findomain,sublist3r,bbot,puredns")
    p.add_argument("--no-external-tools", action="store_true",
                   help="Skip Phase 0 entirely (same as --start-phase 1)")
    p.add_argument("--work-dir", default="/tmp/subhunter",
                   help="Scratch directory for external tool outputs (default /tmp/subhunter)")
    p.add_argument("--low-memory", action="store_true",
                   help="Force low-memory profile (~512MB pod): lower concurrency, "
                        "sequential external tools, built-in wordlist only")
    p.add_argument("--memory-limit-mb", type=int, default=None,
                   help="Override detected cgroup memory limit for tuning (also SUBHUNTER_MEMORY_MB)")
    args = p.parse_args()

    args.mem_profile = get_memory_profile(
        explicit_mb=args.memory_limit_mb, low_memory_flag=args.low_memory)
    profile = args.mem_profile
    mem_tuned = []
    if profile.get("auto_concurrency") and args.concurrency == 500:
        args.concurrency = profile["auto_concurrency"]
        mem_tuned.append(f"concurrency→{args.concurrency}")
    if profile.get("auto_parallel_targets") and args.parallel_targets == 10:
        args.parallel_targets = profile["auto_parallel_targets"]
        mem_tuned.append(f"parallel-targets→{args.parallel_targets}")
    if profile.get("deep_wordlist_cap") and args.deep_wordlist_size == 10000:
        args.deep_wordlist_size = profile["deep_wordlist_cap"]
        mem_tuned.append(f"deep-wordlist→{args.deep_wordlist_size}")
    if profile["label"] != "normal" or mem_tuned:
        detail = ", ".join(mem_tuned) if mem_tuned else "defaults unchanged"
        print(f"🧠 Memory profile: {profile['label']} — {detail}")
    keys = {}

    provider_config_path = os.path.expanduser("~/.config/Subdominator/provider-config.yaml")
    if os.path.exists(provider_config_path):
        try:
            with open(provider_config_path) as f:
                config = yaml.safe_load(f)
            if config and isinstance(config, dict):
                for k, v in config.items():
                    if not k.startswith("_") and v: keys[k] = str(v)
            print(f"📥 Merged keys from {provider_config_path}")
        except Exception as e:
            print(f"⚠️  Could not parse {provider_config_path}: {e}")

    if args.keys_file and os.path.exists(args.keys_file):
        try:
            with open(args.keys_file) as f:
                for k, v in json.load(f).items():
                    if not k.startswith("_"): keys[k] = v
            print(f"📥 Merged keys from {args.keys_file}")
        except Exception as e:
            print(f"⚠️  Could not parse {args.keys_file}: {e}")
    elif args.keys_file:
        print(f"⚠️  Keys file not found: {args.keys_file}")
        
    if args.test_keys:
        await test_keys(keys); return 0

    if not args.domain and not args.input_file:
        print("❌ Error: domain argument or --input_file required"); return 1

    root = re.sub(r'^https?://', '', args.domain.lower().strip()).split("/")[0] if args.domain else ""

    wordlist = list(BUILTIN_WORDS); seen = set(wordlist); builtin_n = len(wordlist)
    loaded = []
    def merge(path, label):
        if not path or not os.path.exists(path):
            if path: print(f"⚠️  Wordlist not found: {path}")
            return
        with open(path) as f:
            words = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        added = 0
        for w in words:
            if w not in seen: wordlist.append(w); seen.add(w); added += 1
        loaded.append((label, path, len(words), added))

    primary = args.wordlist
    if not primary and not profile.get("skip_auto_wordlist"):
        for c in DEFAULT_WORDLIST_PATHS:
            if os.path.exists(c):
                primary = c; print(f"📖 Auto-detected wordlist: {c}"); break
    elif not primary and profile.get("skip_auto_wordlist"):
        print(f"📖 Low-memory mode: built-in wordlist only ({len(BUILTIN_WORDS)} words)")
    if primary: merge(primary, "primary")
    for extra in (args.extra_wordlist or []):
        if extra: merge(extra, "extra")

    args.primary_wordlist_path = primary

    if args.no_external_tools:
        args.external_tools_list = []
        if args.start_phase == 0:
            args.start_phase = 1
    elif args.external_tools:
        args.external_tools_list = [t.strip() for t in args.external_tools.split(",") if t.strip()]
    else:
        args.external_tools_list = None
    if loaded:
        print(f"📖 Wordlist merged:")
        print(f"     Built-in    : {builtin_n:,} words")
        for label, path, total, added in loaded:
            print(f"     {label:<11} : {path}  ({total:,} loaded, {added:,} new)")
        print(f"     TOTAL       : {len(wordlist):,} words")
    else:
        print(f"📖 Built-in only: {builtin_n} words")

    scope = [x.strip() for x in args.scope.split(",") if x.strip()] if args.scope else []
    if scope: print(f"🎯 Scope: {', '.join(scope)}")

    targets = []
    if args.input_file:
        if not os.path.exists(args.input_file):
            print(f"❌ Input file not found: {args.input_file}"); return 1
        with open(args.input_file) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"): continue
                d = re.sub(r'^https?://', '', line.lower()).split("/")[0]
                if d: targets.append(d)
        if not targets:
            print(f"❌ No valid targets in {args.input_file}"); return 1
        print(f"📋 Loaded {len(targets)} targets")
    else:
        targets = [root]

    n_targets = len(targets)
    autoscale_msg = []
    if n_targets == 1:
        scale_label = "MAX (1 target)"
    elif n_targets <= 5:
        scale_label = f"FULL ({n_targets} targets)"
        if args.deep_wordlist_size == 10000:
            args.deep_wordlist_size = 5000
            autoscale_msg.append("deep_wordlist_size 10000→5000")
        if args.max_subs_per_round == 300:
            args.max_subs_per_round = 100
            autoscale_msg.append("max_subs_per_round 300→100")
    elif n_targets <= 20:
        scale_label = f"MEDIUM ({n_targets} targets)"
        if args.deep_wordlist_size == 10000:
            args.deep_wordlist_size = 3000
            autoscale_msg.append("deep_wordlist_size 10000→3000")
        if args.max_subs_per_round == 300:
            args.max_subs_per_round = 50
            autoscale_msg.append("max_subs_per_round 300→50")
        if args.api_recon_max_depth == 3:
            args.api_recon_max_depth = 2
            autoscale_msg.append("api_recon_max_depth 3→2")
    elif n_targets <= 100:
        scale_label = f"LIGHT ({n_targets} targets)"
        if args.deep_wordlist_size == 10000:
            args.deep_wordlist_size = 2000
            autoscale_msg.append("deep_wordlist_size 10000→2000")
        if args.max_subs_per_round == 300:
            args.max_subs_per_round = 30
            autoscale_msg.append("max_subs_per_round 300→30")
        if args.api_recon_max_depth == 3:
            args.api_recon_max_depth = 2
            autoscale_msg.append("api_recon_max_depth 3→2")
        if args.depth == 4:
            args.depth = 3
            autoscale_msg.append("depth 4→3")
    else:
        scale_label = f"MINIMAL ({n_targets} targets)"
        if args.deep_wordlist_size == 10000:
            args.deep_wordlist_size = 1000
            autoscale_msg.append("deep_wordlist_size 10000→1000")
        if args.max_subs_per_round == 300:
            args.max_subs_per_round = 20
            autoscale_msg.append("max_subs_per_round 300→20")
        if args.api_recon_max_depth == 3:
            args.api_recon_max_depth = 1
            autoscale_msg.append("api_recon_max_depth 3→1")
        if args.depth == 4:
            args.depth = 2
            autoscale_msg.append("depth 4→2")

    if autoscale_msg:
        print(f"⚖️  Auto-scaled for batch: {' | '.join(autoscale_msg)}")

    keyed_count = sum(1 for v in keys.values() if v)
    print(f"""
╔═══════════════════════════════════════════════════════════════════╗
║            RECURSIVE SUBDOMAIN HUNTER v4.7.11                      ║
╠═══════════════════════════════════════════════════════════════════╣
║  Targets      : {str(len(targets))+' domain(s) ['+scale_label+']':<50}║
║  Depth        : {args.depth:<50}║
║  Concurrency  : {args.concurrency:<50}║
║  Wordlist     : {str(len(wordlist))+' words':<50}║
║  Deep wordlist: {str(args.deep_wordlist_size)+' (Phase 5c brute)':<50}║
║  API keys     : {str(keyed_count)+' services':<50}║
║  Output dir   : {(args.output_dir or 'cwd'):<50}║
╚═══════════════════════════════════════════════════════════════════╝
""")

    dead = DeadKey()
    if args.output_dir:
        base_out = args.output_dir
    else:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        base_out = os.path.join(script_dir, "subdomain_hunter_results")
    os.makedirs(base_out, exist_ok=True)
    parallel = max(1, min(args.parallel_targets, len(targets)))

    if parallel == 1 or len(targets) == 1:
        results = []
        for i, t in enumerate(targets, 1):
            if len(targets) > 1:
                print(f"\n{'━'*68}\n  TARGET {i}/{len(targets)}  ▸  {t}\n{'━'*68}")
            try:
                c, path = await scan_one_target(t, args, keys, dead, wordlist, scope, base_out)
                results.append((t, c, path))
            except KeyboardInterrupt: print(f"\n⚠️  Interrupted."); break
            except Exception as e:
                print(f"\n❌ Error scanning {t}: {e}")
                results.append((t, None, None))
    else:
        chunk_size = args.chunk_size
        total_targets = len(targets)
        num_chunks = (total_targets + chunk_size - 1) // chunk_size

        print(f"\n🚀 {total_targets} targets — processing in {num_chunks} chunk(s) "
              f"of up to {chunk_size}, {parallel} parallel per chunk\n")

        results = [None] * total_targets
        global_done = [0]

        for chunk_idx in range(num_chunks):
            chunk_start = chunk_idx * chunk_size
            chunk_end = min(chunk_start + chunk_size, total_targets)
            chunk_targets = targets[chunk_start:chunk_end]

            print(f"\n{'═'*68}")
            print(f"  CHUNK {chunk_idx+1}/{num_chunks}  ▸  targets {chunk_start+1}-{chunk_end} of {total_targets}")
            print(f"{'═'*68}\n")

            sem = asyncio.Semaphore(parallel)
            lock = asyncio.Lock()
            real_stdout = sys.__stdout__
            in_progress = {}

            def emit(msg):
                """Write directly to the real terminal."""
                real_stdout.write(msg + "\n")
                real_stdout.flush()

            async def run_one(global_idx, target):
                async with sem:
                    logger_obj = TargetLogger(target)
                    t0 = time.time()
                    emit(f"▶  [{global_idx+1}/{total_targets}] {target}")
                    in_progress[target] = logger_obj
                    c, path = None, None
                    try:
                        c, path = await scan_one_target(
                            target, args, keys, dead, wordlist, scope, base_out,
                            logger=logger_obj)
                    except Exception as e:
                        logger_obj.log(f"❌ Error: {e}", "❌")
                    elapsed = time.time() - t0
                    in_progress.pop(target, None)
                    async with lock:
                        global_done[0] += 1
                        emit(f"\n{'━'*68}\n  ✓ DONE [{global_done[0]}/{total_targets}]  "
                             f"{target}  ({elapsed:.0f}s)\n{'━'*68}")
                        real_stdout.write(logger_obj.get())
                        real_stdout.flush()
                        results[global_idx] = (target, c, path)

            async def heartbeat():
                """First status line after 15s, then every 30s.
                Reads each target's OWN logger buffer — no contamination."""
                try:
                    interval = 15
                    while True:
                        await asyncio.sleep(interval)
                        interval = 30
                        if not in_progress:
                            continue
                        async with lock:
                            emit(f"\n⏳ [heartbeat] {len(in_progress)} target(s) still running:")
                            for target, log_obj in sorted(in_progress.items()):
                                elapsed = int(time.time() - log_obj.t0)
                                mm, ss = divmod(elapsed, 60)
                                last = log_obj.last_line()
                                emit(f"   • {target:<30} {mm:>3}m{ss:02d}s  {last}")
                except asyncio.CancelledError:
                    pass

            hb_task = asyncio.create_task(heartbeat())
            try:
                await asyncio.gather(
                    *[run_one(chunk_start + i, t) for i, t in enumerate(chunk_targets)],
                    return_exceptions=True)
            except KeyboardInterrupt:
                print(f"\n⚠️  Interrupted during chunk {chunk_idx+1}.")
                hb_task.cancel()
                break
            finally:
                hb_task.cancel()
                try: await hb_task
                except Exception: pass

            if chunk_idx + 1 < num_chunks:
                print(f"\n✅ Chunk {chunk_idx+1}/{num_chunks} complete. Starting next chunk...\n")

        results = [r for r in results if r is not None]

    if len(targets) > 1:
        print(f"\n{'═'*68}")
        print(f"  BATCH SUMMARY  —  {len(results)} target(s)")
        print(f"{'═'*68}")
        print(f"  {'Target':<35} {'Subdomains':>12} {'Output':>20}")
        print(f"  {'-'*35} {'-'*12} {'-'*20}")
        total = 0
        for target, count, path in results:
            if count is None:
                print(f"  {target:<35} {'FAILED':>12} {'—':>20}")
            else:
                print(f"  {target:<35} {count:>12} {os.path.basename(path or ''):>20}")
                total += count
        print(f"  {'-'*35} {'-'*12} {'-'*20}")
        print(f"  {'TOTAL':<35} {total:>12}")
        print(f"{'═'*68}\n")

    if dead.dead:
        print(f"\n{'═'*68}")
        print(f"  💀 DEAD KEYS ({len(dead.dead)} services)")
        print(f"{'═'*68}")
        for svc, (status, masked) in sorted(dead.dead.items()):
            print(f"  {svc:<18}  HTTP_{status}  key={masked}")
        print(f"\n  Replace these in DEFAULT_KEYS or --keys-file.")
        print(f"{'═'*68}\n")
        return 2
    return 0

if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()) or 0)
    except KeyboardInterrupt:
        print("\n\n⚠️  Interrupted.")
        sys.exit(130)
