# llm_report/sonar.py
import requests
from .utils import log
from .config import (
    SONAR_HOST_URL,
    SONAR_PROJECT_KEY,
    SONAR_TOKEN,
    SONAR_TOKEN_LLM,
    SONAR_BRANCH,
)

MAX_HOTSPOT_EXAMPLES = 5
MAX_VULN_EXAMPLES = 5
SEVERITY_KEYS = ("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO")

def _empty_vulns():
    """
    Empty structure for Sonar vulnerabilities:
      - total number of vulnerabilities
      - counts by severity
      - examples list
    """
    return {
        "total": 0,
        "by_severity": {k: 0 for k in SEVERITY_KEYS},
        "examples": [],
    }

def fetch_sonar_vulnerabilities() -> dict:
    """
    Fetch SonarQube vulnerabilities for the configured project/branch.

    Returns a dict:
    {
      "total": int,
      "by_severity": {
        "BLOCKER": int,
        "CRITICAL": int,
        "MAJOR": int,
        "MINOR": int,
        "INFO": int,
      },
      "examples": [
        {
          "key": str,
          "severity": str,
          "rule": str,
          "message": str,
          "file": str,
          "line": int | None,
          "creationDate": str | None,
          "author": str | None,
        },
        ...
      ],
    }
    """
    if not (SONAR_HOST_URL and SONAR_PROJECT_KEY and SONAR_TOKEN):
        log("SonarQube config incomplete (SONAR_HOST_URL / SONAR_PROJECT_KEY / SONAR_TOKEN). Skipping Sonar vulns stats.")
        return _empty_vulns()

    url = SONAR_HOST_URL.rstrip("/") + "/api/issues/search"
    params = {
        "componentKeys": SONAR_PROJECT_KEY,
        "types": "VULNERABILITY",
        "resolved": "false",
        "facets": "severities",
        "ps": 50,
        "s": "SEVERITY",
    }
    # if SONAR_BRANCH:
    #     params["branch"] = SONAR_BRANCH

    log(f"Calling SonarQube vulnerabilities: {url} with {params}")
    resp = requests.get(url, params=params, auth=(SONAR_TOKEN, ""), timeout=60)
    if resp.status_code >= 300:
        log(f"SonarQube API error {resp.status_code}: {resp.text}")
        return _empty_vulns()

    data = resp.json()
    result = _empty_vulns()

    # ---- 1) total count ----
    result["total"] = data.get("total", 0)

    # ---- 2) severity counts from facets ----
    for facet in data.get("facets", []):
        if facet.get("property") == "severities":
            for v in facet.get("values", []):
                sev = v.get("val")
                count = v.get("count", 0)
                if sev in result["by_severity"]:
                    result["by_severity"][sev] = count

    log(f"SonarQube vulnerabilities (unresolved, by_severity): {result['by_severity']}")

    # ---- 3) a few example issues ----
    examples = []
    for issue in data.get("issues", [])[:MAX_VULN_EXAMPLES]:
        examples.append(
            {
                "key": issue.get("key"),
                "severity": issue.get("severity"),
                "rule": issue.get("rule"),
                "message": issue.get("message"),
                "file": issue.get("component"),  # includes project + path
                "line": issue.get("line"),
                "creationDate": issue.get("creationDate"),
                "author": issue.get("author") or None,
            }
        )

    result["examples"] = examples
    log(f"Sonar vulns parsed summary: total={result['total']}, examples={len(examples)}")
    return result

def fetch_sonar_hotspots() -> dict:
    """
    Fetch SonarQube Security Hotspots in TO_REVIEW status.

    Returns a dict:
    {
      "total": int,
      "by_category": { "SECURITY_HOTSPOT_CATEGORY": count, ... },
      "secrets_like": int,      # hotspots that look like secrets / hard-coded creds
      "examples": [
        {
          "key": str,
          "category": str,
          "vulnerabilityProbability": str | None,
          "message": str,
          "file": str,
          "line": int | None,
        },
        ...
      ],
    }
    """
    if not (SONAR_HOST_URL and SONAR_PROJECT_KEY and SONAR_TOKEN_LLM):
        log("SonarQube config incomplete for hotspots. Skipping.")
        return {"total": 0, "by_category": {}, "secrets_like": 0, "examples": []}

    url = SONAR_HOST_URL.rstrip("/") + "/api/hotspots/search"
    params = {
        "projectKey": SONAR_PROJECT_KEY,
        "status": "TO_REVIEW",
        "ps": 500,
    }

    log(f"Calling SonarQube hotspots: {url} with {params}")
    resp = requests.get(url, params=params, auth=(SONAR_TOKEN_LLM, ""), timeout=60)
    if resp.status_code >= 300:
        log(f"SonarQube hotspots API error {resp.status_code}: {resp.text}")
        return {"total": 0, "by_category": {}, "secrets_like": 0, "examples": []}

    data = resp.json()
    total = data.get("paging", {}).get("total", 0)

    by_category: dict[str, int] = {}
    secrets_like = 0
    examples = []

    for h in data.get("hotspots", []):
        cat = h.get("securityCategory", "Unknown")
        message_original = h.get("message") or ""
        msg_lower = message_original.lower()

        by_category[cat] = by_category.get(cat, 0) + 1

        if (
            "apikey" in msg_lower
            or "api key" in msg_lower
            or "hard-coded" in msg_lower
            or "hardcoded" in msg_lower
            or "secret" in msg_lower
            or "password" in msg_lower
            or "credential" in msg_lower
        ):
            secrets_like += 1

        if len(examples) < MAX_HOTSPOT_EXAMPLES:
            examples.append(
                {
                    "key": h.get("key"),
                    "category": cat,
                    "vulnerabilityProbability": h.get("vulnerabilityProbability"),
                    "message": message_original,
                    "file": h.get("component"),
                    "line": h.get("line"),
                }
            )

    result = {
        "total": total,
        "by_category": dict(by_category),
        "secrets_like": secrets_like,
        "examples": examples,
    }
    log(f"Sonar hotspots parsed: {result}")
    return result

# llm_report/sonar.py (add this)

def fetch_sonar_quality_gate() -> dict:
    """
    Fetch SonarQube Quality Gate status for the project/branch.

    Returns:
    {
      "status": "OK" | "ERROR" | "WARN" | None,
      "conditions": [
        {
          "metric": str,
          "operator": str | None,
          "errorThreshold": str | None,
          "value": str | None,
          "status": str | None,
        },
        ...
      ],
    }
    """
    if not (SONAR_HOST_URL and SONAR_PROJECT_KEY and SONAR_TOKEN):
        log("SonarQube config incomplete. Skipping quality gate.")
        return {"status": None, "conditions": []}

    url = SONAR_HOST_URL.rstrip("/") + "/api/qualitygates/project_status"
    params = {"projectKey": SONAR_PROJECT_KEY}
    # if SONAR_BRANCH:
    #     params["branch"] = SONAR_BRANCH

    log(f"Calling SonarQube quality gate: {url} with {params}")
    resp = requests.get(url, params=params, auth=(SONAR_TOKEN, ""), timeout=30)
    if resp.status_code >= 300:
        log(f"SonarQube quality gate API error {resp.status_code}: {resp.text}")
        return {"status": None, "conditions": []}

    data = resp.json().get("projectStatus", {})
    status = data.get("status")
    conditions_raw = data.get("conditions") or []
    conditions = [
        {
            "metric": c.get("metricKey"),
            "operator": c.get("comparator"),
            "errorThreshold": c.get("errorThreshold"),
            "value": c.get("actualValue"),
            "status": c.get("status"),
        }
        for c in conditions_raw
    ]

    result = {"status": status, "conditions": conditions}
    log(f"Sonar quality gate: {result}")
    return result

# llm_report/sonar.py (add this)

DEFAULT_MEASURE_KEYS = (
    "coverage",
    "duplicated_lines_density",
    "bugs",
    "vulnerabilities",
    "code_smells",
    "security_hotspots",
    "sqale_index",
    "ncloc"
)

def fetch_sonar_measures(metric_keys: tuple[str, ...] = DEFAULT_MEASURE_KEYS) -> dict:
    """
    Fetch global SonarQube measures for the project/branch.

    Returns:
    {
      "measures": [
        {"metric": "coverage", "value": "82.3"},
        {"metric": "bugs", "value": "0"},
        ...
      ]
    }

    This shape matches how the mailer uses it:
      sonar_measures_list = sonar_measures.get("measures", []) or []
    """
    if not (SONAR_HOST_URL and SONAR_PROJECT_KEY and SONAR_TOKEN):
        log("SonarQube config incomplete. Skipping measures.")
        return {"measures": []}

    url = SONAR_HOST_URL.rstrip("/") + "/api/measures/component"
    params = {
        "component": SONAR_PROJECT_KEY,
        "metricKeys": ",".join(metric_keys),
    }
    # if SONAR_BRANCH:
    #     params["branch"] = SONAR_BRANCH

    log(f"Calling SonarQube measures: {url} with {params}")
    resp = requests.get(url, params=params, auth=(SONAR_TOKEN, ""), timeout=30)
    if resp.status_code >= 300:
        log(f"SonarQube measures API error {resp.status_code}: {resp.text}")
        return {"measures": []}

    data = resp.json()
    measures_raw = data.get("component", {}).get("measures", []) or []

    measures: list[dict] = []
    for m in measures_raw:
        metric = m.get("metric")
        value = m.get("value")
        if metric and value is not None:
            measures.append({"metric": metric, "value": str(value)})
    result = {"measures": measures}
    log(f"Sonar measures: {result}")
    return result
