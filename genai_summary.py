"""Optional GenAI: turn the model's facts into 2 plain sentences.
The ML model decides the score. GenAI only explains. No API key = simple template text."""
import os


def summarize(domain: str, score: int, tier: str, reasons: str):
    fallback = f"{domain} scored {score}/100 ({tier} risk). Main signals: {reasons}."
    if not os.getenv("ANTHROPIC_API_KEY"):
        return fallback, False
    try:
        import anthropic
        client = anthropic.Anthropic()
        prompt = ("You help a domain registry analyst. Using ONLY the facts below, write 2 short "
                  "sentences explaining why this domain was flagged. Do not add any information "
                  "that is not listed.\n\n"
                  f"Domain: {domain}\nRisk score: {score}/100\nSignals: {reasons}")
        msg = client.messages.create(model="claude-sonnet-5-5", max_tokens=150,
                                     messages=[{"role": "user", "content": prompt}])
        return msg.content[0].text.strip(), True
    except Exception:
        return fallback, False