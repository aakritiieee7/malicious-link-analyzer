## Dynamic Malicious Link Analyzer

A Flask-based backend that performs static and dynamic analysis of URLs using headless browsing, network inspection, YARA scanning for downloaded files, heuristic/entropy checks, and Gemini AI for risk classification and content assessment.

### Application View

![Analyzer Screenshot 1](images/scanner-01.png)

![Analyzer Screenshot 2](images/scanner-02.png)

### Features
- Static HEAD/GET fetch (safe preflight)
- Dynamic analysis with Playwright (redirect chain, network, downloads)
- HTML parsing and link extraction
- YARA scanning of downloaded files
- Entropy detection for suspicious payloads and IP tracking signals
- Gemini AI integration for risk scoring and content summary
- Web UI for interactive usage

### Setup
1. Python 3.10+
2. Install dependencies:
```bash
pip install -r requirements.txt
```
3. Install Playwright browsers (one-time):
```bash
python -m playwright install chromium
```
4. Configure environment:
- Copy `.env.example` to `.env` and set values

### Run (Web UI)
```bash
export FLASK_APP=app.main:app
flask run --port 8000
```
Open http://localhost:8000 in your browser, paste a URL, and click Analyze.

### API (Programmatic)
POST `/analyze`
```json
{
  "url": "https://example.com"
}
```
Response (abridged):
```json
{
  "overallVerdict": "HIGH_RISK",
  "aiJudgement": { "link": {"riskScore": 7.5}, "content": {"riskScore": 5.0} },
  "redirectChain": ["https://...", "https://..."],
  "network": { "suspicious": true, "indicators": ["ip-tracking"] },
  "downloads": [{ "filename": "setup.zip", "yaraMatches": ["RuleName"] }],
  "html": { "title": "...", "links": { "internal": ["/a"], "external": ["https://b"] } },
  "trace": {"static_ms": 100, "dynamic_ms": 800, "total_ms": 900}
}
```

### Notes
- Use responsibly and only on URLs you are authorized to test.
- Some sites may block headless browsers; behavior may vary.

### Configuration
- Environment variables in `.env`:
  - `GEMINI_API_KEY` (optional; if not set, AI returns neutral)
  - `GEMINI_MODEL` (default `gemini-1.5-flash`)
  - `ANALYSIS_TIMEOUT_SECONDS` (default 40)
  - `ALLOW_DOMAINS`, `DENY_DOMAINS` (comma-separated, optional)
  - `RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW_SECONDS` (in-memory throttling)
  - `LOG_SAMPLE_RATE` (0.0–1.0)

### YARA Rules
Place `.yar` files in `yararules/`. A minimal example is provided.
