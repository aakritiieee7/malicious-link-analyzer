from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup


def parse_html_overview(html: str, base_url: str) -> Dict[str, Any]:
    overview: Dict[str, Any] = {
        "title": "",
        "textSnippet": "",
        "links": {"internal": [], "external": []},
        "iframes": {"count": 0, "hidden": 0},
        "crossSiteResources": {"forms": [], "scripts": [], "images": [], "styles": []},
        "interactionLocks": {"rightClickDisabled": False, "mouseOverManipulation": False},
    }
    if not html:
        return overview

    soup = BeautifulSoup(html, "html.parser")
    title_tag = soup.find("title")
    overview["title"] = title_tag.get_text(strip=True) if title_tag else ""

    text_content = soup.get_text(separator=" ", strip=True)
    words = text_content.split()
    overview["textSnippet"] = " ".join(words[:100])

    base_netloc = urlparse(base_url).netloc
    internal: List[str] = []
    external: List[str] = []

    for a in soup.find_all("a", href=True):
        href = a.get("href")
        abs_url = urljoin(base_url, href)
        if urlparse(abs_url).netloc == base_netloc:
            internal.append(abs_url)
        else:
            external.append(abs_url)

    overview["links"] = {"internal": internal, "external": external}

    # IFrames and hidden ones
    iframes = soup.find_all("iframe")
    hidden = 0
    for fr in iframes:
        style = (fr.get("style") or "").lower()
        width = fr.get("width") or ""
        height = fr.get("height") or ""
        if "display:none" in style or "visibility:hidden" in style or width in ("0", "1") or height in ("0", "1"):
            hidden += 1
    overview["iframes"] = {"count": len(iframes), "hidden": hidden}

    # Cross-site resource loading
    def netloc_diff(u: str) -> bool:
        return urlparse(u).netloc != base_netloc

    # Forms
    forms_external: List[str] = []
    for f in soup.find_all("form"):
        action = f.get("action") or ""
        if action:
            abs_action = urljoin(base_url, action)
            if netloc_diff(abs_action):
                forms_external.append(abs_action)
    # Scripts
    scripts_external: List[str] = []
    for s in soup.find_all("script", src=True):
        src = urljoin(base_url, s.get("src"))
        if netloc_diff(src):
            scripts_external.append(src)
    # Images
    images_external: List[str] = []
    for im in soup.find_all("img", src=True):
        src = urljoin(base_url, im.get("src"))
        if netloc_diff(src):
            images_external.append(src)
    # Stylesheets
    styles_external: List[str] = []
    for l in soup.find_all("link", rel=True, href=True):
        rels = [r.lower() for r in l.get("rel")]
        if "stylesheet" in rels:
            href = urljoin(base_url, l.get("href"))
            if netloc_diff(href):
                styles_external.append(href)

    overview["crossSiteResources"] = {
        "forms": forms_external,
        "scripts": scripts_external,
        "images": images_external,
        "styles": styles_external,
    }

    # Interaction locks
    scripts_text = " ".join([s.get_text(separator=" ", strip=True) for s in soup.find_all("script")])
    right_click_disabled = ("oncontextmenu=null" in scripts_text.lower()) or ("document.oncontextmenu" in scripts_text.lower()) or ("preventDefault()" in scripts_text and "contextmenu" in scripts_text)
    mouse_over_manip = ("onmouseover" in scripts_text.lower()) and ("location" in scripts_text.lower() or "href" in scripts_text.lower())

    overview["interactionLocks"] = {
        "rightClickDisabled": right_click_disabled,
        "mouseOverManipulation": mouse_over_manip,
    }

    return overview
