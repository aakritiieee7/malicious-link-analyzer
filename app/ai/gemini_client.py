import os
from typing import Any, Dict, List

try:
    from google import genai
except Exception:  # pragma: no cover
    genai = None


class GeminiClient:
    def __init__(self, api_key: str | None, model: str = "gemini-1.5-flash") -> None:
        self.api_key = api_key
        self.model = model
        self._client = None
        if api_key and genai is not None:
            try:
                self._client = genai.Client(api_key=api_key)
            except Exception:
                self._client = None

    def _neutral(self, reason: str) -> Dict[str, Any]:
        return {"riskScore": 0.0, "reason": reason}

    def evaluate_link_heuristics(self, original_url: str, final_url: str, title: str) -> Dict[str, Any]:
        if not self._client:
            return self._neutral("AI disabled or unavailable")
        prompt = (
            "Analyze the following data: Original URL was '" + original_url +
            "' redirecting to '" + final_url + "'. The title is '" + title +
            "'. Assess URL structure for phishing: typos, excessive subdomains, suspicious keywords. "
            "Give a risk rating (0-10) and a brief justification."
        )
        try:
            response = self._client.models.generate(
                model=self.model,
                contents=prompt,
            )
            text = response.text if hasattr(response, "text") else str(response)
            score = 0.0
            for token in text.split():
                try:
                    val = float(token.strip().strip(".,"))
                    if 0.0 <= val <= 10.0:
                        score = val
                        break
                except Exception:
                    continue
            return {"riskScore": score, "reason": text[:400]}
        except Exception as e:
            return self._neutral("AI error: " + str(e))

    def summarize_content_risk(self, snippet: str) -> Dict[str, Any]:
        if not self._client:
            return self._neutral("AI disabled or unavailable")
        prompt = (
            "Does this page content contain urgent language or impersonate a brand (Microsoft/PayPal/etc)?\n\n" + snippet +
            "\nAnswer with a short justification and a risk score (0-10)."
        )
        try:
            response = self._client.models.generate(
                model=self.model,
                contents=prompt,
            )
            text = response.text if hasattr(response, "text") else str(response)
            score = 0.0
            for token in text.split():
                try:
                    val = float(token.strip().strip(".,"))
                    if 0.0 <= val <= 10.0:
                        score = val
                        break
                except Exception:
                    continue
            return {"riskScore": score, "reason": text[:400]}
        except Exception as e:
            return self._neutral("AI error: " + str(e))

    def evaluate_ad_texts(self, texts: List[str]) -> Dict[str, Any]:
        if not self._client:
            return self._neutral("AI disabled or unavailable")
        joined = " \n".join([t for t in texts if t][:600])
        if not joined:
            return {"riskScore": 0.0, "reason": "No ad text provided"}
        prompt = (
            "Analyze the following ad/popup text for social engineering and scam tactics. "
            "Focus on urgency, unrealistic claims, and impersonation. Provide a risk rating (1-10) and a brief justification.\n\n" + joined
        )
        try:
            response = self._client.models.generate(
                model=self.model,
                contents=prompt,
            )
            text = response.text if hasattr(response, "text") else str(response)
            score = 0.0
            for token in text.split():
                try:
                    val = float(token.strip().strip(".,"))
                    if 0.0 <= val <= 10.0:
                        score = val
                        break
                except Exception:
                    continue
            return {"riskScore": score, "reason": text[:400]}
        except Exception as e:
            return self._neutral("AI error: " + str(e))
