from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Literal
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()

RiskLevel = Literal["Low", "Medium", "High"]


class Verdict(BaseModel):
    level: RiskLevel
    summary: str = Field(min_length=1, max_length=300)


class RedFlag(BaseModel):
    tactic: str = Field(min_length=1, max_length=80)
    evidence: str = Field(min_length=1, max_length=240)
    reason: str = Field(min_length=1, max_length=320)


class AnalysisResult(BaseModel):
    verdict: Verdict
    red_flags: list[RedFlag] = Field(default_factory=list)
    next_actions: list[str] = Field(min_length=2, max_length=4)


class AnalysisError(Exception):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'()]+")
_EMAIL_DOMAIN_RE = re.compile(r"(?i)\b[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})\b")
_BARE_URL_RE = re.compile(
    r"(?i)^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:/[^\s]*)?$"
)

_BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amzn.to"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com"},
    "whatsapp": {"whatsapp.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "dhl": {"dhl.com"},
    "stripe": {"stripe.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
}

_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "is.gd",
    "tiny.cc",
}

_SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "loan",
    "win",
    "gq",
    "tk",
    "ml",
    "cf",
    "vip",
    "icu",
    "work",
    "support",
    "cam",
    "buzz",
}

_SENSITIVE_PATH_WORDS = (
    "login",
    "signin",
    "verify",
    "account",
    "password",
    "bank",
    "wallet",
    "claim",
    "prize",
    "reward",
    "bonus",
    "refund",
    "secure",
    "update",
)

_TEXT_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "Artificial urgency",
        re.compile(
            r"(?i)\b(?:within \d+ hours?|act now|immediately|final warning|urgent action required|"
            r"expires? today|limited[- ]time|account (?:will be |has been )?(?:suspended|locked|closed|terminated))\b"
        ),
        "Pressures the recipient to act quickly without verifying legitimacy.",
    ),
    (
        "Credential or payment solicitation",
        re.compile(
            r"(?i)\b(?:verify your (?:account|identity|password|payment|card)|"
            r"confirm your (?:password|pin|ssn|social security|bank|credit card|seed phrase|recovery phrase)|"
            r"enter your (?:password|pin|otp|verification code|cvv)|"
            r"wire transfer|gift cards?|crypto(?:currency)? wallet)\b"
        ),
        "Requests sensitive credentials, verification codes, or irreversible payment methods.",
    ),
    (
        "Too-good-to-be-true offer",
        re.compile(
            r"(?i)\b(?:you(?:'ve| have)? won|congratulations[!,. ]+(?:you|winner)|"
            r"claim your (?:prize|reward|bonus|refund|grant|inheritance)|"
            r"free (?:iphone|macbook|gift card|crypto|btc|eth)|guaranteed profit|risk[- ]free returns?)\b"
        ),
        "Uses unsolicited prizes, giveaways, or guaranteed financial gains to lure clicks.",
    ),
    (
        "Authority or legal threat",
        re.compile(
            r"(?i)\b(?:arrest warrant|legal action|tax refund|fraud department|unusual sign[- ]in activity)\b"
        ),
        "Invokes authority, fraud alerts, or legal consequences to induce compliance.",
    ),
]

_RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "required": ["verdict", "red_flags", "next_actions"],
    "properties": {
        "verdict": {
            "type": "OBJECT",
            "required": ["level", "summary"],
            "properties": {
                "level": {"type": "STRING", "enum": ["Low", "Medium", "High"]},
                "summary": {"type": "STRING"},
            },
        },
        "red_flags": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "required": ["tactic", "evidence", "reason"],
                "properties": {
                    "tactic": {"type": "STRING"},
                    "evidence": {"type": "STRING"},
                    "reason": {"type": "STRING"},
                },
            },
        },
        "next_actions": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
    },
}

_SYSTEM_PROMPT = """You are a senior application and phishing security analyst.
Assess the user-provided message, email excerpt, or URL for digital scam, phishing, fake offer, or social-engineering risk.

Rules:
1. Classify verdict.level strictly as "Low", "Medium", or "High", with a concise single-line verdict.summary.
2. In red_flags, list specific indicators found ONLY in the provided input. Each item must have:
   - tactic: short label (e.g. "Lookalike domain", "Artificial urgency", "Credential harvesting", "Fake prize lure")
   - evidence: exact substring, domain, or URL copied verbatim from the input
   - reason: one concise sentence explaining why it is risky
   If the input is benign with no credible scam indicators, return an empty red_flags array [].
3. Use the provided deterministic signals as technical context, but evaluate full context (e.g., do not mark a benign message or official domain as High risk without actual malicious indicators).
4. In next_actions, provide 2 to 4 concrete, immediate safety actions tailored to the input.
5. Be factual, neutral, and concise. Never invent quotes, URLs, or statistics."""


def _normalize_homoglyphs(label: str) -> str:
    return (
        label.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _edit_distance(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _registrable_domain(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _extract_urls(content: str) -> list[str]:
    stripped = content.strip()
    matches = [m.group(0).rstrip(".,);]>\"'") for m in _URL_RE.finditer(content)]
    if not matches and "\n" not in stripped and " " not in stripped and _BARE_URL_RE.match(stripped):
        matches.append(stripped)
    seen: set[str] = set()
    urls: list[str] = []
    for u in matches:
        if u not in seen:
            seen.add(u)
            urls.append(u)
    return urls


def _check_domain_risks(host: str, evidence: str, flags: list[RedFlag]) -> None:
    host_lower = host.lower().strip(".")
    if not host_lower:
        return

    try:
        ipaddress.ip_address(host_lower.strip("[]"))
        flags.append(
            RedFlag(
                tactic="IP-address URL",
                evidence=evidence,
                reason="Uses a raw IP address instead of a registered domain name to obscure destination identity.",
            )
        )
        return
    except ValueError:
        pass

    if "xn--" in host_lower or any(ord(ch) > 127 for ch in host_lower):
        flags.append(
            RedFlag(
                tactic="IDN / Punycode domain",
                evidence=host_lower,
                reason="Contains internationalized or Punycode characters often abused for visual lookalike domains.",
            )
        )

    reg_domain = _registrable_domain(host_lower)
    if reg_domain in _SHORTENERS:
        flags.append(
            RedFlag(
                tactic="Shortened URL",
                evidence=evidence,
                reason="Link shortener conceals the actual destination domain prior to clicking.",
            )
        )

    labels = [p for p in host_lower.split(".") if p]
    if len(labels) >= 4:
        flags.append(
            RedFlag(
                tactic="Deep subdomain nesting",
                evidence=host_lower,
                reason="Uses multiple stacked subdomains, a common technique to mimic trusted brands before the true domain.",
            )
        )

    tld = labels[-1] if labels else ""
    if tld in _SUSPICIOUS_TLDS:
        flags.append(
            RedFlag(
                tactic="High-risk top-level domain",
                evidence=host_lower,
                reason=f"Uses the .{tld} TLD, which is frequently associated with disposable scam and phishing domains.",
            )
        )

    tokens = [t for t in re.split(r"[-.]", host_lower) if t]
    norm_tokens = [_normalize_homoglyphs(t) for t in tokens]
    for brand, official_domains in _BRAND_DOMAINS.items():
        if reg_domain in official_domains:
            continue
        if any(tok == brand or ntok == brand for tok, ntok in zip(tokens, norm_tokens)):
            flags.append(
                RedFlag(
                    tactic="Brand impersonation domain",
                    evidence=host_lower,
                    reason=f"References or mimics '{brand}' outside its official domain ({', '.join(sorted(official_domains))}).",
                )
            )
            break
        if len(brand) >= 5 and any(
            _edit_distance(tok, brand) == 1 or _edit_distance(ntok, brand) == 1
            for tok, ntok in zip(tokens, norm_tokens)
        ):
            flags.append(
                RedFlag(
                    tactic="Lookalike domain",
                    evidence=host_lower,
                    reason=f"Domain closely resembles '{brand}' via typosquatting or character substitution.",
                )
            )
            break


def run_deterministic_checks(content: str) -> list[RedFlag]:
    flags: list[RedFlag] = []

    for raw_url in _extract_urls(content):
        to_parse = raw_url if raw_url.lower().startswith(("http://", "https://")) else f"http://{raw_url}"
        parsed = urlparse(to_parse)
        if "@" in parsed.netloc:
            flags.append(
                RedFlag(
                    tactic="Deceptive URL userinfo (@)",
                    evidence=raw_url,
                    reason="Uses '@' in the authority section so the text before '@' looks like the site while routing to the host after '@'.",
                )
            )
        host = parsed.hostname or ""
        _check_domain_risks(host, raw_url, flags)

        combined_path = f"{parsed.path}?{parsed.query}".lower()
        if raw_url.lower().startswith("http://") and any(w in combined_path for w in _SENSITIVE_PATH_WORDS):
            flags.append(
                RedFlag(
                    tactic="Unencrypted HTTP link",
                    evidence=raw_url,
                    reason="Uses plain HTTP without TLS encryption on a page targeting credentials, payments, or claims.",
                )
            )

    for m in _EMAIL_DOMAIN_RE.finditer(content):
        _check_domain_risks(m.group(1), m.group(0), flags)

    for tactic, pattern, reason in _TEXT_PATTERNS:
        for m in pattern.finditer(content):
            flags.append(RedFlag(tactic=tactic, evidence=m.group(0), reason=reason))
            break

    deduped: list[RedFlag] = []
    seen: set[tuple[str, str]] = set()
    for f in flags:
        key = (f.tactic.lower(), f.evidence.lower())
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def _merge_flags(llm_flags: list[RedFlag], det_flags: list[RedFlag], level: RiskLevel) -> list[RedFlag]:
    merged = list(llm_flags)
    if level == "Low" and not llm_flags:
        return []
    existing_evidence = {f.evidence.lower() for f in merged}
    existing_tactics = {f.tactic.lower() for f in merged}
    for df in det_flags:
        ev = df.evidence.lower()
        tactic = df.tactic.lower()
        if ev in existing_evidence or tactic in existing_tactics:
            continue
        merged.append(df)
        existing_evidence.add(ev)
        existing_tactics.add(tactic)
    return merged[:8]


async def analyze_content(content: str) -> AnalysisResult:
    if not (os.getenv("GEMINI_API_KEY", "").strip() or os.getenv("API_KEY", "").strip()):
        load_dotenv(override=True)
    api_key = (os.getenv("GEMINI_API_KEY", "").strip() or os.getenv("API_KEY", "").strip())
    if not api_key:
        raise AnalysisError("Server missing GEMINI_API_KEY in .env.", status_code=500)

    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
    base_url = (
        os.getenv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta").strip()
        or "https://generativelanguage.googleapis.com/v1beta"
    ).rstrip("/")

    det_flags = run_deterministic_checks(content)
    det_summary = [f.model_dump() for f in det_flags]

    user_prompt = (
        f"Deterministic technical signals detected:\n{json.dumps(det_summary, indent=2)}\n\n"
        f"Input to analyze:\n\"\"\"\n{content}\n\"\"\""
    )

    payload = {
        "systemInstruction": {
            "parts": [{"text": _SYSTEM_PROMPT}],
        },
        "contents": [
            {
                "role": "user",
                "parts": [{"text": user_prompt}],
            }
        ],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
            "responseSchema": _RESPONSE_SCHEMA,
        },
    }

    headers = {
        "x-goog-api-key": api_key,
        "Content-Type": "application/json",
    }

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{base_url}/models/{model}:generateContent",
                headers=headers,
                json=payload,
            )
    except httpx.TimeoutException as exc:
        raise AnalysisError("Analysis timed out waiting for Gemini.", status_code=504) from exc
    except httpx.HTTPError as exc:
        raise AnalysisError(f"Upstream request failed: {exc}", status_code=502) from exc

    if resp.status_code >= 400:
        detail = resp.text[:300]
        try:
            err_json = resp.json()
            detail = err_json.get("error", {}).get("message", detail)
        except ValueError:
            pass
        raise AnalysisError(f"Gemini API error ({resp.status_code}): {detail}", status_code=502)

    try:
        data = resp.json()
        parts = data["candidates"][0]["content"]["parts"]
        raw_content = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        parsed = json.loads(raw_content)
        if isinstance(parsed.get("next_actions"), list) and len(parsed["next_actions"]) > 4:
            parsed["next_actions"] = parsed["next_actions"][:4]
        result = AnalysisResult.model_validate(parsed)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise AnalysisError("Received malformed structured output from Gemini.", status_code=502) from exc

    result.red_flags = _merge_flags(result.red_flags, det_flags, result.verdict.level)
    return result
