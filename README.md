# ScamShield

A minimal FastAPI utility for assessing digital scams, phishing messages, fraudulent URLs, and social-engineering attempts.

## How It Works

1. **Deterministic checks** (`analyzer.py`): inspects extracted URLs, email domains, and text for IP-literal hosts, `@` userinfo deception, Punycode/IDN domains, link shorteners, deep subdomain nesting, high-risk TLDs, brand-impersonation/homoglyph lookalikes, unencrypted HTTP on sensitive paths, and urgency/credential/lure/authority phrases.
2. **Contextual assessment** (`analyzer.py`): sends the input and deterministic findings to the Gemini `generateContent` API with a strict JSON schema.
3. **Structured output** (`main.py` + `static/index.html`): returns and renders three sections:
   - **Risk Verdict**: `Low`, `Medium`, or `High` with a single-line summary.
   - **Why It Appears Risky**: specific red flags quoting exact phrases, domains, or URLs from the input.
   - **What To Do Next**: 2–4 immediate safety actions.

## Project Structure

```text
Scam-Sheild/
├── main.py             # FastAPI app, POST /analyze validation, static serving
├── analyzer.py         # Deterministic checks + Gemini structured JSON call
├── requirements.txt    # Python dependencies
├── .env.example        # Environment variable template
├── .gitignore          # Excludes .env and Python cache files
└── static/
    └── index.html      # Single-page vanilla HTML/CSS/JS interface
```

## Setup

1. Install dependencies:
   ```powershell
   python -m pip install -r requirements.txt
   ```

2. Create a `.env` file from `.env.example` and add your Gemini API key:
   ```env
   GEMINI_API_KEY=your_gemini_api_key
   GEMINI_MODEL=gemini-3.5-flash-lite
   GEMINI_BASE_URL=https://generativelanguage.googleapis.com/v1beta
   ```

3. Start the server:
   ```powershell
   python -m uvicorn main:app --host 127.0.0.1 --port 8000
   ```

4. Open `http://127.0.0.1:8000` in your browser.

## API

### `POST /analyze`

**Request**
```json
{
  "content": "https://paypa1-support.xyz/login"
}
```

**Response (`200 OK`)**
```json
{
  "verdict": {
    "level": "High",
    "summary": "High-risk phishing URL impersonating PayPal."
  },
  "red_flags": [
    {
      "tactic": "Brand impersonation domain",
      "evidence": "paypa1-support.xyz",
      "reason": "Mimics 'paypal' outside its official domain."
    }
  ],
  "next_actions": [
    "Do not open the link or enter credentials.",
    "Navigate directly to the official paypal.com domain instead."
  ]
}
```
