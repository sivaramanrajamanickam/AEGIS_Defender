"""Cloud exposure checks that need no cloud credentials.

1. Public storage buckets referenced by the site's own pages (S3 / Google Cloud Storage / Azure Blob / DigitalOcean Spaces):
   is the bucket listable by anyone? (always checked at profile active_safe; the client published the reference.)
2. Guessed bucket names derived from the domain - ONLY if scope.probe_cloud_names is true, because a guessed name may belong
   to somebody else. Reads a public listing only; never downloads objects.
3. Dangling DNS / subdomain-takeover candidates: CNAME -> cloud/SaaS provider whose target no longer resolves.
For authenticated configuration audits of AWS/Azure/GCP use the Prowler adapter (read-only credentials, run by the client or you).
"""
from __future__ import annotations

import asyncio
import re

import httpx

from ..models import Verification as V

BUCKET_REFS = [
    ("s3", re.compile(r"https?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com", re.I)),
    ("s3", re.compile(r"https?://s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])/", re.I)),
    ("gcs", re.compile(r"https?://storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])", re.I)),
    ("gcs", re.compile(r"https?://([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com", re.I)),
    ("azure", re.compile(r"https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9\-]{3,63})", re.I)),
    ("spaces", re.compile(r"https?://([a-z0-9\-]{3,63})\.[a-z0-9]+\.digitaloceanspaces\.com", re.I)),
]
SUFFIXES = ["", "-assets", "-static", "-media", "-uploads", "-backup", "-backups", "-dev", "-staging", "-prod", "-files", "-public", "-data", "-logs"]

# provider -> (CNAME suffix regex, human name)
TAKEOVER = [
    (re.compile(r"\.s3[.\-].*amazonaws\.com\.?$|\.s3\.amazonaws\.com\.?$", re.I), "AWS S3 website"),
    (re.compile(r"\.herokuapp\.com\.?$|\.herokudns\.com\.?$", re.I), "Heroku"),
    (re.compile(r"\.github\.io\.?$", re.I), "GitHub Pages"),
    (re.compile(r"\.azurewebsites\.net\.?$|\.cloudapp\.azure\.com\.?$|\.trafficmanager\.net\.?$|\.blob\.core\.windows\.net\.?$|\.azureedge\.net\.?$", re.I), "Microsoft Azure"),
    (re.compile(r"\.cloudfront\.net\.?$", re.I), "AWS CloudFront"),
    (re.compile(r"\.elasticbeanstalk\.com\.?$", re.I), "AWS Elastic Beanstalk"),
    (re.compile(r"\.netlify\.app\.?$|\.netlify\.com\.?$", re.I), "Netlify"),
    (re.compile(r"\.vercel\.app\.?$|\.vercel-dns\.com\.?$", re.I), "Vercel"),
    (re.compile(r"\.pantheonsite\.io\.?$", re.I), "Pantheon"),
    (re.compile(r"\.zendesk\.com\.?$", re.I), "Zendesk"),
    (re.compile(r"\.shopify\.com\.?$|\.myshopify\.com\.?$", re.I), "Shopify"),
    (re.compile(r"\.surge\.sh\.?$", re.I), "Surge"),
    (re.compile(r"\.readme\.io\.?$", re.I), "Readme"),
    (re.compile(r"\.ghost\.io\.?$", re.I), "Ghost"),
]


def find_bucket_refs(text: str) -> set[tuple[str, str, str]]:
    out = set()
    for kind, rx in BUCKET_REFS:
        for m in rx.finditer(text):
            if kind == "azure":
                out.add((kind, m.group(1).lower(), m.group(2)))
            else:
                out.add((kind, m.group(1).lower(), ""))
    return out


def classify_listing(kind: str, status: int, body: str) -> str | None:
    """'listable' | 'exists-private' | None"""
    if kind == "s3":
        if status == 200 and "<ListBucketResult" in body:
            return "listable"
        if status == 403 and "AccessDenied" in body:
            return "exists-private"
    elif kind == "gcs":
        if status == 200 and ("<ListBucketResult" in body or '"kind": "storage#objects"' in body):
            return "listable"
        if status == 403:
            return "exists-private"
    elif kind == "azure":
        if status == 200 and "<EnumerationResults" in body:
            return "listable"
    elif kind == "spaces":
        if status == 200 and "<ListBucketResult" in body:
            return "listable"
    return None


def _list_url(kind: str, name: str, extra: str) -> str:
    if kind == "s3":
        return f"https://{name}.s3.amazonaws.com/?max-keys=3"
    if kind == "gcs":
        return f"https://storage.googleapis.com/{name}/?max-keys=3"
    if kind == "azure":
        return f"https://{name}.blob.core.windows.net/{extra}?restype=container&comp=list&maxresults=3"
    return f"https://{name}.digitaloceanspaces.com/?max-keys=3"


async def _probe_bucket(client: httpx.AsyncClient, kind, name, extra):
    url = _list_url(kind, name, extra)
    try:
        r = await client.get(url, follow_redirects=False)
    except httpx.HTTPError:
        return None, url, 0
    return classify_listing(kind, r.status_code, r.text[:5000]), url, len(re.findall(r"<Key>|<Name>", r.text[:5000]))


async def check_buckets(a):
    texts = [a.home_text] + list(getattr(a, "js_texts", []))
    refs = set()
    for t in texts:
        refs |= find_bucket_refs(t or "")
    guessed = set()
    if getattr(a.g.scope, "probe_cloud_names", False):
        base = a.host.split(".")
        stem = base[-2] if len(base) >= 2 else base[0]
        for suf in SUFFIXES:
            guessed.add(("s3", stem + suf, ""))
            guessed.add(("gcs", stem + suf, ""))
    items = [(k, n, e, "referenced by site") for k, n, e in refs] + [(k, n, e, "guessed from domain") for k, n, e in guessed - refs]
    a.assets.append({"type": "cloud_buckets_checked", "value": f"{len(refs)} referenced, {len(guessed)} guessed"})
    sem = asyncio.Semaphore(3)

    async def one(k, n, e, how):
        async with sem:
            await a.g.throttle()
            a.g.audit and a.g.audit("cloud_probe", f"{k}:{n} ({how})")
            state, url, count = await _probe_bucket(a.client, k, n, e)
        if state == "listable":
            a.add(title=f"Public cloud storage bucket lists its contents ({k.upper()}: {n})", category="cloud-exposure", severity="high", url=url,
                  evidence=f"Anonymous listing request returned a file index ({how}); object names not stored", confidence="high", verification=V.CONFIRMED.value,
                  cwe=["CWE-200", "CWE-732"], rule_id=f"cloud:bucket-listable:{k}:{n}",
                  impact="Anyone can enumerate (and often download) every file in the bucket: backups, customer uploads, source code.",
                  remediation="Turn on 'Block public access' (S3) / uniform access + remove allUsers (GCS) / set container access to Private (Azure). Serve public files via a CDN with a limited prefix.")
        elif state == "exists-private" and how == "referenced by site":
            a.assets.append({"type": "cloud_bucket", "value": f"{k}:{n}", "state": "exists, listing denied"})
    await asyncio.gather(*(one(*i) for i in items[:60]))


def _resolve_cname(name: str):
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = 5
    try:
        return [str(x.target) for x in r.resolve(name, "CNAME")]
    except Exception:
        return []


def _resolves(name: str) -> bool:
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = 5
    for t in ("A", "AAAA"):
        try:
            r.resolve(name, t)
            return True
        except Exception:
            continue
    return False


async def check_dangling_dns(a):
    subs = {x["value"] for x in a.assets if x.get("type") == "subdomain"} | {a.host, "www." + a.host.removeprefix("www.")}
    loop = asyncio.get_running_loop()
    for host in sorted(subs)[:80]:
        cn = await loop.run_in_executor(None, _resolve_cname, host)
        for target in cn:
            prov = next((n for rx, n in TAKEOVER if rx.search(target)), None)
            if not prov:
                continue
            alive = await loop.run_in_executor(None, _resolves, target.rstrip("."))
            if not alive:
                a.add(title=f"Dangling DNS: {host} points to an unclaimed {prov} resource", category="cloud-exposure", severity="high", asset=host, url=f"dns://{host}",
                      evidence=f"{host} CNAME {target} but {target} does not resolve", confidence="medium", verification=V.LIKELY.value, cwe=["CWE-1021"],
                      rule_id=f"cloud:dangling-dns:{host}",
                      impact="An attacker can register that name on the provider and serve content (phishing, malware, cookie theft) from the client's own domain.",
                      remediation=f"Delete the DNS record for {host} if the {prov} resource is no longer used, or re-create the resource under the client's account.")
