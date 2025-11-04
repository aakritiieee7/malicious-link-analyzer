import asyncio
import os
import re
import random
import tempfile
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from playwright.async_api import async_playwright

SUSPICIOUS_EXTENSIONS = (".exe", ".bat", ".cmd", ".scr", ".js", ".jar", ".vbs", ".ps1", ".zip", ".rar", ".7z")
IP_TRACKING_HINTS = (
    "ip-api.com",
    "ipify.org",
    "api.ipify.org",
    "ipinfo.io",
    "geoip",
)

# Reputable ad networks and CDNs (for comparison)
REPUTABLE_AD_NETWORKS = {
    "googleads", "googlesyndication", "doubleclick", "google-analytics",
    "facebook.com", "fbcdn.net", "amazon-adsystem", "amazonaws.com",
    "cloudfront.net", "cloudflare.com", "jsdelivr.net", "cdnjs.cloudflare.com",
    "unpkg.com", "bootstrapcdn.com", "maxcdn.com", "fastly.net",
    "adnxs.com", "openx.net", "pubmatic.com", "rubiconproject.com",
}

# Minimal device and UA rotation pools
USER_AGENTS = [
    # Desktop
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    # Mobile
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
]

TIMEZONES = ["UTC", "America/New_York", "Europe/Berlin", "Asia/Singapore"]
LOCALES = ["en-US", "en-GB", "de-DE", "fr-FR"]
GEO_COORDS = [
    {"latitude": 40.7128, "longitude": -74.0060},
    {"latitude": 52.5200, "longitude": 13.4050},
    {"latitude": 1.3521, "longitude": 103.8198},
]

STEALTH_SCRIPT = """
// navigator.webdriver removal
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
// languages
Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
// plugins length > 0
Object.defineProperty(navigator, 'plugins', { get: () => [1,2,3] });
// Chrome runtime spoof
window.chrome = { runtime: {} };
"""

FINGERPRINTING_HINTS = (
    "fingerprintjs", "CanvasRenderingContext2D", "toDataURL", "WebGLRenderingContext",
    "AudioContext", "RTCPeerConnection", "navigator.hardwareConcurrency"
)


def _is_reputable(domain: str) -> bool:
    lower = domain.lower()
    return any(reputable in lower for reputable in REPUTABLE_AD_NETWORKS)


async def perform_dynamic_analysis(url: str, timeout_seconds: int = 40, *,
                                   user_agent: Optional[str] = None,
                                   timezone_id: Optional[str] = None,
                                   locale: Optional[str] = None,
                                   geolocation: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "redirectChain": [],
        "finalUrl": None,
        "finalHtml": "",
        "downloads": [],
        "networkIndicators": {"suspicious": False, "indicators": []},
        "antiBot": {"blocked": False, "status": None, "reason": None},
        "fingerprinting": {"hints": []},
        "popups": {"dialogs": [], "modals": [], "sources": []},
        "thirdParty": {"domains": [], "unknownAdDomains": [], "suspiciousPosts": []},
    }

    indicators: List[str] = []

    # Rotation defaults
    ua = user_agent or random.choice(USER_AGENTS)
    tz = timezone_id or random.choice(TIMEZONES)
    loc = locale or random.choice(LOCALES)
    geo = geolocation or random.choice(GEO_COORDS)

    with tempfile.TemporaryDirectory(prefix="dl_") as download_dir:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--disable-blink-features=AutomationControlled"]) 
            context = await browser.new_context(
                accept_downloads=True,
                user_agent=ua,
                timezone_id=tz,
                locale=loc,
                geolocation=geo,
                permissions=["geolocation"],
            )

            downloaded_items: List[Dict[str, Any]] = []

            async def on_download(download):
                path = await download.path()
                suggested = download.suggested_filename
                try:
                    save_path = os.path.join(download_dir, suggested)
                    await download.save_as(save_path)
                    downloaded_items.append({"filename": suggested, "path": save_path})
                except Exception:
                    downloaded_items.append({"filename": suggested, "path": path or ""})

            context.on("download", on_download)

            page = await context.new_page()
            await page.add_init_script(STEALTH_SCRIPT)

            redirect_chain: List[str] = []
            first_status: Optional[int] = None

            # Third-party audit helpers
            third_party_domains: set[str] = set()
            unknown_ad_domains: set[str] = set()
            suspicious_posts: List[Dict[str, Any]] = []
            base_host: Optional[str] = None
            popup_sources: List[Dict[str, Any]] = []

            async def on_dialog(dialog):
                try:
                    msg = dialog.message
                except Exception:
                    try:
                        msg = dialog.message()
                    except Exception:
                        msg = "(unknown)"
                result["popups"]["dialogs"].append(str(msg)[:500])
                # Try to get source frame/script
                try:
                    frame = await dialog.frame()
                    frame_url = frame.url if frame else None
                    popup_sources.append({"type": "js_dialog", "message": str(msg)[:200], "source": frame_url})
                except Exception:
                    pass
                try:
                    await dialog.dismiss()
                except Exception:
                    pass

            page.on("dialog", on_dialog)

            async def on_request(request):
                nonlocal base_host
                if base_host is None:
                    try:
                        base_host = urlparse(page.url).netloc or None
                    except Exception:
                        base_host = None
                req_url = request.url
                req_method = request.method
                # Third-party collection
                try:
                    netloc = urlparse(req_url).netloc
                    if base_host and netloc and netloc != base_host:
                        third_party_domains.add(netloc)
                        # Check if unknown ad domain
                        if not _is_reputable(netloc):
                            # Heuristic: likely ad if path contains ad-related keywords or serves JS/iframe
                            path_lower = urlparse(req_url).path.lower()
                            if any(keyword in path_lower or keyword in netloc.lower() for keyword in ["ad", "ads", "banner", "popup", "pop", "track"]):
                                unknown_ad_domains.add(netloc)
                        if req_method == "POST":
                            body = request.post_data or ""
                            if body:
                                # Check for high entropy or suspicious patterns
                                if len(body) > 128:
                                    # High entropy check
                                    if re.search(r"[A-Za-z0-9+/=]{64,}", body):
                                        suspicious_posts.append({
                                            "url": req_url,
                                            "length": len(body),
                                            "reason": "high_entropy_body"
                                        })
                                    # IP or user data patterns
                                    if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", body):
                                        suspicious_posts.append({
                                            "url": req_url,
                                            "length": len(body),
                                            "reason": "contains_ip"
                                        })
                except Exception:
                    pass
                if req_url.lower():
                    if any(h in req_url.lower() for h in IP_TRACKING_HINTS):
                        indicators.append("ip-tracking-request")

            async def on_response(response):
                nonlocal first_status
                try:
                    if first_status is None:
                        first_status = response.status
                    headers = response.headers
                    disp = headers.get("content-disposition", "").lower()
                    if "attachment" in disp:
                        indicators.append("content-disposition-attachment")
                    if response.url:
                        if any(response.url.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
                            indicators.append("suspicious-extension")
                except Exception:
                    pass

            page.on("request", on_request)
            page.on("response", on_response)

            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=timeout_seconds * 1000)
                redirect_chain.append(page.url)
                try:
                    await page.wait_for_load_state("networkidle", timeout=min(5000, timeout_seconds * 1000))
                except Exception:
                    pass
                for _ in range(3):
                    prev = page.url
                    await asyncio.sleep(1)
                    if page.url != prev:
                        redirect_chain.append(page.url)
                html = await page.content()
                # Fingerprinting hints in HTML
                lower = html.lower()
                fp_hits = [h for h in FINGERPRINTING_HINTS if h.lower() in lower]
                result["fingerprinting"] = {"hints": fp_hits}

                # Enhanced modal detection with source tracking
                modals: List[Dict[str, Any]] = []
                try:
                    role_dialogs = await page.locator('[role="dialog"]').all()
                    for loc in role_dialogs[:10]:
                        try:
                            txt = await loc.inner_text()
                            if txt and len(txt.strip()) > 10:
                                # Get computed style for z-index
                                z_idx = await loc.evaluate("el => window.getComputedStyle(el).zIndex")
                                frame = await loc.frame()
                                frame_url = frame.url if frame else None
                                modals.append({
                                    "text": txt.strip()[:500],
                                    "zIndex": z_idx,
                                    "source": frame_url
                                })
                                popup_sources.append({
                                    "type": "html_modal",
                                    "text": txt.strip()[:200],
                                    "source": frame_url
                                })
                        except Exception:
                            pass
                except Exception:
                    pass
                try:
                    # High z-index overlays
                    high_z_elements = await page.evaluate("""
                        () => {
                            const els = Array.from(document.querySelectorAll('div, section, aside'));
                            return els.filter(el => {
                                const style = window.getComputedStyle(el);
                                const z = parseInt(style.zIndex) || 0;
                                return z > 999 && (el.offsetWidth > 200 || el.offsetHeight > 200);
                            }).map(el => ({
                                text: el.innerText.trim().substring(0, 500),
                                zIndex: parseInt(window.getComputedStyle(el).zIndex) || 0,
                                visible: el.offsetParent !== null
                            }));
                        }
                    """)
                    for item in high_z_elements[:10]:
                        if item.get("text") and item.get("visible"):
                            modals.append(item)
                            popup_sources.append({
                                "type": "high_z_overlay",
                                "text": item.get("text", "")[:200],
                                "source": None
                            })
                except Exception:
                    pass
                result["popups"]["modals"] = modals
                result["popups"]["sources"] = popup_sources

                result["finalHtml"] = html
                result["finalUrl"] = page.url
                result["redirectChain"] = redirect_chain

                # Anti-bot: blocked if first status 403/429 or content mentions bot/captcha
                if first_status in (403, 429):
                    result["antiBot"] = {"blocked": True, "status": first_status, "reason": "http_status"}
                elif re.search(r"captcha|are you human|bot", lower):
                    result["antiBot"] = {"blocked": True, "status": first_status, "reason": "captcha_or_bot_text"}

            except Exception as e:
                result["error"] = str(e)
            finally:
                result["downloads"] = downloaded_items
                result["thirdParty"] = {
                    "domains": sorted(list(third_party_domains))[:50],
                    "unknownAdDomains": sorted(list(unknown_ad_domains))[:50],
                    "suspiciousPosts": suspicious_posts[:50]
                }
                await context.close()
                await browser.close()

    if len(result.get("redirectChain", [])) > 3:
        indicators.append("multi-stage-redirects")

    result["networkIndicators"] = {
        "suspicious": len(set(indicators)) > 0,
        "indicators": sorted(list(set(indicators))),
        "fingerprint": {"ua": ua, "tz": tz, "locale": loc},
    }
    return result
