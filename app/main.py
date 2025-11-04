import asyncio
import json
import os
import time
import idna
from typing import Any, Dict

from dotenv import load_dotenv
from flask import Flask, jsonify, request, g, render_template

from app.analysis.static_fetch import perform_static_prefetch
from app.analysis.dynamic_analyzer import perform_dynamic_analysis
from app.analysis.html_parse import parse_html_overview
from app.analysis.yara_scanner import YaraScanner
from app.analysis.url_heuristics import url_heuristics
from app.analysis.domain_trust import domain_trust
from app.ai.gemini_client import GeminiClient
from app.config import AppConfig
from app.observability.logging import setup_json_logging, assign_request_id
from app.utils.rate_limit import RateLimiter
from app.utils.net import is_private_host, resolve_ips

load_dotenv()

app = Flask(__name__)

config = AppConfig.from_env()
logger = setup_json_logging(sample_rate=config.log_sample_rate)

rate_limiter = RateLimiter(
    max_requests=config.rate_limit_requests,
    window_seconds=config.rate_limit_window_seconds,
)

yara_rules_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "yararules")
yara_scanner = YaraScanner(rules_directory=yara_rules_dir)

gemini = GeminiClient(
    api_key=config.gemini_api_key,
    model=config.gemini_model,
)

DEFAULT_TIMEOUT = config.analysis_timeout_seconds
MAX_URL_LEN = 2048


def compute_overall_verdict(scores: Dict[str, float]) -> str:
    combined = 0.0
    weight_total = 0.0
    for _, score in scores.items():
        weight = 1.0
        combined += score * weight
        weight_total += weight
    avg = combined / weight_total if weight_total else 0.0
    if avg >= 7.5:
        return "MALICIOUS"
    if avg >= 5.0:
        return "HIGH_RISK"
    return "SAFE"


@app.before_request
def _assign_request_id_and_rate_limit():
    assign_request_id()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if not rate_limiter.allow(ip or "unknown"):
        if request.accept_mimetypes.accept_json and not request.accept_mimetypes.accept_html:
            return jsonify({"error": "rate_limited"}), 429
        return render_template("index.html", error="Rate limit exceeded. Try again later."), 429


@app.after_request
def _set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=()"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'"
    return resp


@app.get("/")
def index():
    return render_template("index.html")


def _validate_and_guard(url: str) -> Dict[str, Any] | None:
    if not url or not url.lower().startswith(("http://", "https://")):
        return {"error": "Enter a valid http(s) URL"}
    if len(url) > MAX_URL_LEN:
        return {"error": "URL too long"}
    host = url.split("//", 1)[-1].split("/", 1)[0]
    try:
        _ = idna.encode(host)
        puny = host.lower().startswith("xn--")
    except Exception:
        puny = True
    if puny and config.block_punycode:
        return {"error": "Punycode domains are blocked"}
    if not config.allow_private_ips and is_private_host(host):
        return {"error": "Target resolves to private/loopback IP and is blocked"}
    return None


def _analyze(url: str, timeout_seconds: int) -> Dict[str, Any]:
    t0 = time.time()
    warnings = []

    initial_host = url.split("//", 1)[-1].split("/", 1)[0]
    initial_ips = resolve_ips(initial_host)
    try:
        puny_init = initial_host.lower().startswith("xn--")
        if puny_init and not config.block_punycode:
            warnings.append("punycode_domain")
    except Exception:
        pass

    static_result = perform_static_prefetch(url)
    url_heur = url_heuristics(url)

    t1 = time.time()
    dynamic_result = asyncio.run(perform_dynamic_analysis(url=url, timeout_seconds=timeout_seconds))
    t2 = time.time()

    final_url = dynamic_result.get("finalUrl") or static_result.get("finalUrl") or url
    final_host = final_url.split("//", 1)[-1].split("/", 1)[0]

    final_ips = resolve_ips(final_host)
    if not config.allow_private_ips and any(is_private_host(final_host) for _ in [0]):
        return {"error": "dns_rebinding_private_blocked"}
    if set(ip for ip in initial_ips) and set(ip for ip in final_ips) and set(initial_ips) != set(final_ips):
        warnings.append("dns_ips_changed")

    html_overview = parse_html_overview(dynamic_result.get("finalHtml", ""), final_url)

    # Scan HTML content with YARA rules
    html_content = dynamic_result.get("finalHtml", "")
    html_yara_matches = yara_scanner.scan_content(html_content, "html_content") if html_content else []

    downloads = dynamic_result.get("downloads", [])
    for item in downloads:
        file_path = item.get("path")
        if file_path:
            item["yaraMatches"] = yara_scanner.scan_file(file_path)

    trust = domain_trust(final_url)

    aij_link = gemini.evaluate_link_heuristics(
        original_url=url,
        final_url=final_url,
        title=html_overview.get("title", "")
    )

    first_100_words = html_overview.get("textSnippet", "")
    aij_content = gemini.summarize_content_risk(snippet=first_100_words)

    # Gemini ad-text heuristic (popups)
    popup_texts = (dynamic_result.get("popups", {}).get("dialogs", []) or []) + (dynamic_result.get("popups", {}).get("modals", []) or [])
    ad_eval = gemini.evaluate_ad_texts(popup_texts)

    scores = {
        "aiLink": aij_link.get("riskScore", 0.0),
        "aiContent": aij_content.get("riskScore", 0.0),
        "redirects": min(len(dynamic_result.get("redirectChain", [])) * 1.5, 10.0),
        "downloads": 8.0 if any(item.get("yaraMatches") for item in downloads) else (5.0 if downloads else 0.0),
        "network": 6.5 if dynamic_result.get("networkIndicators", {}).get("suspicious", False) else 0.0,
        "domainAge": 7.0 if (trust.get("whois", {}).get("ageDays") or 9999) < 30 else 0.0,
        "cert": 6.0 if trust.get("certificate", {}).get("mismatch") else 0.0,
        "urlHeur": 6.0 if (url_heur.get("ipInUrl") or url_heur.get("manySubdomains") or url_heur.get("phishingKeywords")) else 0.0,
        "adHeur": min(ad_eval.get("riskScore", 0.0), 10.0),
    }

    response: Dict[str, Any] = {
        "overallVerdict": compute_overall_verdict(scores),
        "aiJudgement": {"link": aij_link, "content": aij_content},
        "redirectChain": dynamic_result.get("redirectChain", []),
        "finalUrl": final_url,
        "static": static_result,
        "network": dynamic_result.get("networkIndicators", {}),
        "downloads": downloads,
        "html": {**html_overview, "yaraMatches": html_yara_matches},
        "urlHeuristics": url_heur,
        "domainTrust": trust,
        "antiBot": dynamic_result.get("antiBot", {}),
        "fingerprinting": dynamic_result.get("fingerprinting", {}),
        "popups": dynamic_result.get("popups", {}),
        "thirdParty": dynamic_result.get("thirdParty", {}),
        "adScamHeuristic": ad_eval,
        "warnings": warnings,
        "trace": {
            "static_ms": int((t1 - t0) * 1000),
            "dynamic_ms": int((t2 - t1) * 1000),
            "total_ms": int((time.time() - t0) * 1000),
        }
    }
    return response


@app.post("/scan")
def scan_form():
    url = request.form.get("url", "").strip()
    try:
        timeout_seconds = int(request.form.get("timeoutSeconds", str(DEFAULT_TIMEOUT)))
    except Exception:
        timeout_seconds = DEFAULT_TIMEOUT

    guard = _validate_and_guard(url)
    if guard:
        return render_template("index.html", error=guard["error"]), 400

    host = url.split("//", 1)[-1].split("/", 1)[0].lower()
    if config.deny_domains and any(host.endswith(d) or host == d for d in config.deny_domains):
        return render_template("index.html", error="Domain is denied"), 403
    if config.allow_domains and not any(host.endswith(a) or host == a for a in config.allow_domains):
        return render_template("index.html", error="Domain not allowed"), 403

    result = _analyze(url, timeout_seconds)
    logger.info("scan_form_complete")
    return render_template("result.html", result=result)


@app.post("/analyze")
def analyze_url():
    payload = request.get_json(silent=True) or {}
    url = payload.get("url")

    guard = _validate_and_guard(url if isinstance(url, str) else "")
    if guard:
        return jsonify(guard), 400

    host = url.split("//", 1)[-1].split("/", 1)[0].lower()
    if config.deny_domains and any(host.endswith(d) or host == d for d in config.deny_domains):
        return jsonify({"error": "Domain is denied"}), 403
    if config.allow_domains and not any(host.endswith(a) or host == a for a in config.allow_domains):
        return jsonify({"error": "Domain not allowed"}), 403

    timeout_seconds = payload.get("timeoutSeconds", DEFAULT_TIMEOUT)
    result = _analyze(url, timeout_seconds)
    logger.info("analyze_complete")
    return app.response_class(
        response=json.dumps(result, ensure_ascii=False),
        status=200,
        mimetype="application/json"
    )


@app.get("/health")
def health():
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
