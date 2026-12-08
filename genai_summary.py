"""GenAI summary, FREE by default (local Ollama model). No API key, no payment.
Order: 1) local Ollama  2) Claude API (only if ANTHROPIC_API_KEY is set)  3) plain template text.
The ML model decides the score. GenAI only explains it in plain words."""
import json
import os
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")

def _prompt(domain, score, tier, reasons):
    return ("You help a domain registry analyst. Using ONLY the facts below, write 2 short "
            "sentences explaining why this domain was flagged. Do not add any information "
            "that is not listed. Do not claim the domain is definitely phishing; say it "
            "matches suspicious patterns.\n\n"
            f"Domain: {domain}\nRisk score: {score}/100\nSignals: {reasons}")


def _ollama(prompt):
    body = json.dumps({"model": OLLAMA_MODEL, "prompt": prompt, "stream": False,
                       "options": {"temperature": 0.2, "num_predict": 120}}).encode()
    req = urllib.request.Request(OLLAMA_URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.loads(r.read())["response"].strip()


def _claude(prompt):
    import anthropic
    msg = anthropic.Anthropic().messages.create(
        model="claude-sonnet-5-5", max_tokens=150,
        messages=[{"role": "user", "content": prompt}])
    return msg.content[0].text.strip()


def summarize(domain: str, score: int, tier: str, reasons: str):
    """Returns (text, used_ai)."""
    fallback = f"{domain} scored {score}/100 ({tier} risk). Main signals: {reasons}."
    prompt = _prompt(domain, score, tier, reasons)
    try:
        text = _ollama(prompt)
        if text:
            return text, True
    except Exception:
        pass
    if os.getenv("ANTHROPIC_API_KEY"):
        try:
            return _claude(prompt), True
        except Exception:
            pass
    return fallback, False