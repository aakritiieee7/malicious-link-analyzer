import requests
from typing import Any, Dict, List


def perform_static_prefetch(url: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "originalUrl": url,
        "finalUrl": None,
        "redirectChain": [],
        "headers": {},
        "status": None,
        "error": None,
    }
    try:
        head_resp = requests.head(url, allow_redirects=True, timeout=10)
        chain: List[str] = [r.url for r in head_resp.history] + [head_resp.url]
        result["redirectChain"] = chain
        result["finalUrl"] = head_resp.url
        result["headers"] = dict(head_resp.headers)
        result["status"] = head_resp.status_code
        return result
    except Exception as e:
        result["error"] = str(e)
        # Try a lightweight GET if HEAD fails
        try:
            get_resp = requests.get(url, allow_redirects=True, timeout=12)
            chain2: List[str] = [r.url for r in get_resp.history] + [get_resp.url]
            result["redirectChain"] = chain2
            result["finalUrl"] = get_resp.url
            result["headers"] = dict(get_resp.headers)
            result["status"] = get_resp.status_code
        except Exception as e2:
            result["error"] = f"prefetch failed: {e}; get failed: {e2}"
        return result
