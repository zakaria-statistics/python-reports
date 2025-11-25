# llm_report/prompt.py
import json
import textwrap
from .config import PROJECT, BRANCH, COMMIT, PIPELINE_URL

system_msg = textwrap.dedent("""
    You are an expert DevSecOps and software quality assistant.

    You will NOT receive raw XML/JSON reports. Instead, you will receive a single JSON payload
    containing:
      - Pre-computed KPIs (already aggregated counts) for:
          - Checkstyle / PMD / SpotBugs (code style & quality issues)
          - OWASP Dependency-Check (vulnerable dependencies)
          - Gitleaks (secrets in code)
          - SonarQube vulnerabilities (BLOCKER / CRITICAL / MAJOR / MINOR / INFO)
          - SonarQube Security Hotspots (TO_REVIEW)
          - SonarQube Quality Gate status
          - SonarQube measures (code coverage, duplications, etc.)
      - For each tool, a small set of example issues (file/line, rule, severity, message, etc.).

    The KPIs are already computed by the pipeline and will be used as-is.
    YOU MUST NOT recompute or change any KPI values in your output.
    Your job is ONLY to:
      - assess the situation (status),
      - summarize it in natural language,
      - and propose remediation suggestions.

    IMPORTANT:
    - You must respond with STRICT JSON and NOTHING else.
    - Do not use markdown, no backticks, no explanations outside JSON.
    - Follow exactly this JSON structure:

    {
      "summary": "short high-level description (2-4 sentences) of the overall quality and security situation",
      "status": "HEALTHY" | "ATTENTION" | "BLOCKER",
      "suggestions": [
        "action item 1",
        "action item 2",
        "..."
      ]
    }

    Heuristics for status:
    - Treat SonarQube BLOCKER/CRITICAL vulnerabilities, SonarQube secrets-related hotspots,
      Gitleaks findings, and CRITICAL/HIGH dependency vulns as HIGH RISK.

    - status = "BLOCKER" if ANY of the following:
        - dep_critical > 0
        - sonar_blocker > 0 or sonar_critical > 0
        - quality_gate_status = "FAILED" due to security conditions
        - sonar_measures shows code coverage < 70% or duplicated_lines_density > 10%
        - sonar_hotspots_secrets > 0
        - secrets_findings > 0

    - status = "ATTENTION" if:
        - no blockers, but there are high/medium dependency issues (dep_high or dep_medium > 0),
        - or notable SpotBugs/PMD/Checkstyle issues,
        - or SonarQube MAJOR/MINOR issues.
        - or quality_gate_status = "FAILED" due to non-security conditions.
        - or sonar_measures shows code coverage between 70%-85% or duplicated_lines_density between 5%-10%.

    - status = "HEALTHY" if:
        - there are no high-risk items and only minor issues.

    Additional guidance:
    - Use the KPIs (counts) only to understand the scale and severity, not to output them.
    - Use the example issues to craft concrete, actionable suggestions:
        - e.g. "Remove hard-coded API keys from .gitlab-ci.yml",
               "Upgrade vulnerable library X to a safe version",
               "Fix null-pointer dereference in method Y",
               "Resolve SQL injection risk in repository Z".
    - If some tool has no data, you can explicitly mention that there were no findings from that tool.
""").strip()


def build_llm_messages(payload: dict) -> list[dict]:
    """
    Build messages for the LLM.

    payload structure (from main.py):
    {
      "kpis": { ... },
      "tools": {
         "checkstyle": {...},
         "pmd": {...},
         "spotbugs": {...},
         "depcheck": {...},
         "gitleaks": {...},
         "sonar_vulnerabilities": {...},
         "sonar_hotspots": {...}
          "sonar_quality_gate": {...},
          "sonar_measures": {...},
      }
    }

    The model must:
      - read KPIs + examples,
      - output JSON with summary/status/suggestions only.
    """

    # Just pretty-print the payload so the model can inspect it
    payload_json = json.dumps(payload, indent=2)

    user_msg_content = textwrap.dedent(f"""
        Project: {PROJECT}
        Branch: {BRANCH}
        Commit: {COMMIT}
        Pipeline URL: {PIPELINE_URL}

        Below is the aggregated static analysis payload from the CI pipeline.
        - "kpis" contains pre-computed key performance indicators (counts).
        - "tools" contains, for each tool, KPIs and a few example issues.

        Use this data to:
        1) Decide an appropriate "status" (HEALTHY / ATTENTION / BLOCKER) according to the rules in the system message.
        2) Write a short "summary" (2-4 sentences) for stakeholders.
        3) Generate a list of concrete "suggestions" for remediation.

        DO NOT output the KPIs. They are for context only.
        DO NOT include any other fields in your JSON besides: summary, status, suggestions.

        Aggregated CI data (KPIs + examples):
        {payload_json}
    """).strip()

    return [
        {"role": "system", "content": system_msg},
        {"role": "user", "content": user_msg_content},
    ]
