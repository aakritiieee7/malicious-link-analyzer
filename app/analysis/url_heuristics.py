import re
from difflib import SequenceMatcher
from typing import Any, Dict
from urllib.parse import urlparse

POPULAR_BRANDS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com",
    "facebook.com", "netflix.com", "bankofamerica.com", "wellsfargo.com",
]

PHISHING_KEYWORDS = [
    "secure", "login", "verify", "bank", "update", "password", "signin", "account"
]

IPV4_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _domain_from_host(host: str) -> str:
    parts = host.split('.')
    if len(parts) >= 2:
        return parts[-2] + "." + parts[-1]
    return host


def url_heuristics(url: str) -> Dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    path = parsed.path or ""

    # IP address in URL
    ip_like = IPV4_REGEX.match(host or "") is not None

    # Subdomain depth
    subdomain_count = max(0, (host.count('.') - 1)) if host else 0
    many_subdomains = subdomain_count >= 3

    # Double slash in path
    double_slash = "//" in path

    # Phishing keywords
    lower_url = url.lower()
    keyword_hits = [k for k in PHISHING_KEYWORDS if k in lower_url]

    # Typosquatting (coarse): compare base domain to popular brands
    base = _domain_from_host(host) if host else ""
    typo_target = None
    typo_ratio = 0.0
    if base:
        for brand in POPULAR_BRANDS:
            ratio = SequenceMatcher(None, base, brand).ratio()
            if ratio > typo_ratio:
                typo_ratio = ratio
                typo_target = brand
    likely_typo = bool(typo_target and typo_target != base and typo_ratio >= 0.85)

    return {
        "host": host,
        "path": path,
        "ipInUrl": ip_like,
        "subdomainCount": subdomain_count,
        "manySubdomains": many_subdomains,
        "doubleSlashInPath": double_slash,
        "phishingKeywords": keyword_hits,
        "typosquatting": {"likely": likely_typo, "target": typo_target, "similarity": round(typo_ratio, 3)},
    }
