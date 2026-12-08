"""GenAI text helpers, FREE by default (local Ollama model). No API key, no payment.
Order: 1) local Ollama  2) Claude API (only if ANTHROPIC_API_KEY is set)  3) plain template text.
The ML model decides the score. GenAI only explains it / drafts text. The analyst reviews it."""
import json
import os
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")


def _ollama(prompt, max_tokens=120):
    body = json.dumps({"model": OLLAMA_MODEL, "prompt": prompt, "stream": False,
                       "keep_alive": "30m",
                       "options": {"temperature": 0.2, "num_predict": max_tokens}}).encode()
    req = urllib.request.Request(OLLAMA_URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read())["response"].strip()


def _claude(prompt, max_tokens=150):
    import anthropic
    msg = anthropic.Anthropic().messages.create(
        model="claude-sonnet-5-5", max_tokens=max_tokens,
        messages=[{"role": "user", "content": prompt}])
    return msg.content[0].text.strip()


def _generate(prompt, max_tokens):
    """Returns (text, used_ai). text is None when no AI is available."""
    try:
        text = _ollama(prompt, max_tokens)
        if text:
            return text, True
    except Exception:
        pass
    if os.getenv("ANTHROPIC_API_KEY"):
        try:
            return _claude(prompt, max_tokens), True
        except Exception:
            pass
    return None, False


def summarize(domain: str, score: int, tier: str, reasons: str):
    """2 plain sentences. Returns (text, used_ai). Low-risk domains skip the AI (saves time)."""
    fallback = f"{domain} scored {score}/100 ({tier} risk). Main signals: {reasons}."
    if tier == "Low":
        return fallback, False
    prompt = ("You help a domain registry analyst. Using ONLY the facts below, write 2 short "
              "sentences explaining why this domain was flagged. Do not add any information "
              "that is not listed. Do not claim the domain is definitely phishing; say it "
              "matches suspicious patterns.\n\n"
              f"Domain: {domain}\nRisk score: {score}/100\nSignals: {reasons}")
    text, used = _generate(prompt, 120)
    return (text, True) if used else (fallback, False)


def draft_report(domain: str, score: int, tier: str, reasons: str, age_days=None):
    """Draft abuse report for the analyst to edit. Returns (text, used_ai)."""
    age = f"{age_days} days" if age_days is not None else "not checked"
    fallback = ("ABUSE REPORT (DRAFT: analyst review required)\n\n"
                f"Domain: {domain}\nRisk score: {score}/100 ({tier})\nDomain age: {age}\n"
                f"Signals observed: {reasons}\n\n"
                "Suggested action: review manually and, if confirmed, follow the registry's "
                "abuse-handling process.")
    prompt = ("Write a short draft abuse report for a domain registry analyst. Use ONLY the facts "
              "below. Use these headings: Summary, Evidence, Suggested action. Keep it under 120 words. "
              "State that this is an automated risk signal that needs human review. Do not invent "
              "any details.\n\n"
              f"Domain: {domain}\nRisk score: {score}/100 ({tier})\nDomain age: {age}\nSignals: {reasons}")
    text, used = _generate(prompt, 260)
    return (text, True) if used else (fallback, False)