# llm_report/llm_client.py
import json
import requests
from .config import LLM_API_KEY, LLM_API_URL, LLM_MODEL, DRY_RUN
from .utils import log


def call_llm(messages: list[dict]) -> dict:
    """
    Call the LLM with the given messages and expect a STRICT JSON response:

    {
      "summary": str,
      "status": "HEALTHY" | "ATTENTION" | "BLOCKER",
      "suggestions": [ ... ]
    }
    """

    if DRY_RUN:
        log("DRY_RUN=true: skipping real LLM call, returning fake data.")
        return {
            "summary": "Fake summary (DRY_RUN). This is just a test of the integration.",
            "status": "ATTENTION",
            "suggestions": [
                "Fix the critical dependency vulnerability before releasing.",
                "Fix SonarQube CRITICAL vulnerabilities and authentication-related hotspots (hard-coded secrets).",
                "Address the most frequent code style violations to improve maintainability.",
            ],
        }

    log("Calling LLM API...")
    headers = {
        "Authorization": f"Bearer {LLM_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": LLM_MODEL,
        "messages": messages,
        "temperature": 0.2,
    }

    resp = requests.post(LLM_API_URL, headers=headers, json=payload, timeout=120)
    if resp.status_code >= 300:
        raise SystemExit(
            f"LLM API error {resp.status_code}: {resp.status_code} {resp.text}"
        )

    data = resp.json()
    content = data["choices"][0]["message"]["content"]
    log("Raw LLM content:")
    log(content)

    # Try to parse JSON
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as e:
        log(f"ERROR: LLM did not return valid JSON: {e}")
        return {
            "summary": "LLM response could not be parsed as JSON. Check logs.",
            "status": "ATTENTION",
            "kpis": {},
            "suggestions": [],
        }

    # Normalize structure to what main.py expects
    summary = parsed.get("summary") or "No summary provided by LLM."
    status = parsed.get("status") or "ATTENTION"


    suggestions = parsed.get("suggestions")
    if not isinstance(suggestions, list):
        suggestions = []

    return {
        "summary": summary,
        "status": status,
        "suggestions": suggestions,
    }
