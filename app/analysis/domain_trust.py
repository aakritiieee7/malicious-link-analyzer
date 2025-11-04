import datetime
import socket
import ssl
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import whois


def _get_cert(hostname: str, port: int = 443) -> Optional[dict]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return cert
    except Exception:
        return None


def _cert_names(cert: dict) -> Dict[str, Any]:
    names = []
    try:
        for t in cert.get('subject', []):
            for key, val in t:
                if key == 'commonName':
                    names.append(val)
        for t in cert.get('subjectAltName', []):
            if t[0] == 'DNS':
                names.append(t[1])
    except Exception:
        pass
    return {"names": list(sorted(set(names)))}


def domain_trust(url: str) -> Dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    data: Dict[str, Any] = {
        "host": host,
        "https": parsed.scheme.lower() == 'https',
        "whois": {"ageDays": None, "created": None},
        "certificate": {"valid": False, "names": [], "mismatch": None},
    }

    # WHOIS
    try:
        w = whois.whois(host)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if isinstance(created, datetime.datetime):
            age = (datetime.datetime.utcnow() - created.replace(tzinfo=None)).days
            data["whois"] = {"ageDays": age, "created": created.isoformat()}
    except Exception:
        pass

    # Certificate (only for HTTPS)
    if data["https"] and host:
        cert = _get_cert(host)
        if cert:
            names = _cert_names(cert).get("names", [])
            data["certificate"]["valid"] = True
            data["certificate"]["names"] = names
            # Mismatch if host not covered by any cert name (wildcards loosely)
            mismatch = True
            for n in names:
                if n.startswith('*.'):
                    if host.endswith(n[2:]):
                        mismatch = False
                        break
                if n.lower() == host.lower():
                    mismatch = False
                    break
            data["certificate"]["mismatch"] = mismatch
    return data
