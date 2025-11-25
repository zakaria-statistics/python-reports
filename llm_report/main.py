# llm_report/main.py
import json
from pathlib import Path
from .utils import log
from .pdf_report import generate_pdf_report
from .get_reports import collect_reports
from .api_sonar import fetch_sonar_vulnerabilities, fetch_sonar_hotspots, fetch_sonar_measures, fetch_sonar_quality_gate
from .prompt import build_llm_messages
from .llm_client import call_llm
from .mailer import send_email
from .details import (
    extract_checkstyle_details,
    extract_pmd_details,
    extract_spotbugs_details,
    extract_depcheck_details,
    extract_gitleaks_details,
)

def main():
    log("Starting LLM report generation...")
    reports = collect_reports()
    sonar_vulns = fetch_sonar_vulnerabilities()
    sonar_hotspots = fetch_sonar_hotspots()
    sonar_quality_gate = fetch_sonar_quality_gate()
    sonar_measures = fetch_sonar_measures()

    no_vulns = sonar_vulns.get("total", 0) == 0
    no_hotspots = sonar_hotspots.get("total", 0) == 0
    no_measures = len(sonar_measures.get("measures", [])) == 0
    no_quality_gate = sonar_quality_gate.get("status") is None

    if not reports and no_vulns and no_hotspots and no_measures and no_quality_gate:
        log("No local reports and no SonarQube data (vulns, hotspots, measures or quality gate). Exiting.")
        return
    
    # 🔹 Extract detailed examples from other tools
    log("Extracting details from local reports...")

    checkstyle_details = extract_checkstyle_details(reports)
    pmd_details = extract_pmd_details(reports)
    spotbugs_details = extract_spotbugs_details(reports)
    depcheck_details = extract_depcheck_details(reports)
    gitleaks_details = extract_gitleaks_details(reports)

    # 4) Compute global KPIs (numbers) in Python – NOT in the LLM
    dep_by_sev = depcheck_details.get("by_severity", {}) or {}
    sonar_by_sev = sonar_vulns.get("by_severity", {}) or {}

    kpis = {
        "checkstyle_issues": checkstyle_details.get("total", 0),
        "pmd_issues": pmd_details.get("total", 0),
        "spotbugs_issues": spotbugs_details.get("total", 0),

        "dep_critical": dep_by_sev.get("CRITICAL", 0),
        "dep_high": dep_by_sev.get("HIGH", 0),
        "dep_medium": dep_by_sev.get("MEDIUM", 0),
        "dep_low": dep_by_sev.get("LOW", 0),

        "secrets_findings": gitleaks_details.get("total", 0),

        "sonar_blocker": sonar_by_sev.get("BLOCKER", 0),
        "sonar_critical": sonar_by_sev.get("CRITICAL", 0),
        "sonar_major": sonar_by_sev.get("MAJOR", 0),
        "sonar_minor": sonar_by_sev.get("MINOR", 0),
        "sonar_info": sonar_by_sev.get("INFO", 0),

        "sonar_hotspots_total": sonar_hotspots.get("total", 0),
        "sonar_hotspots_secrets": sonar_hotspots.get("secrets_like", 0),

        "quality_gate_status": sonar_quality_gate.get("status", "UNKNOWN"),
        "quality_gate_conditions": len(sonar_quality_gate.get("conditions", [])),

        "sonar_measures": len(sonar_measures.get("measures", [])),
    }
    log(f"Computed KPIs: {kpis}")

    # 5) Build a compact payload for the LLM: KPIs + examples per tool
    payload = {
        "kpis": kpis,
        "tools": {
            "checkstyle": checkstyle_details,
            "pmd": pmd_details,
            "spotbugs": spotbugs_details,
            "depcheck": depcheck_details,
            "gitleaks": gitleaks_details,
            "sonar_vulnerabilities": sonar_vulns,
            "sonar_hotspots": sonar_hotspots,
            "sonar_quality_gate": sonar_quality_gate,
            "sonar_measures": sonar_measures,
        },
    }

    messages = build_llm_messages(payload)
    llm_report = call_llm(messages)

     # 7) Merge LLM narrative with the structured technical data
    enriched_report = {
        "summary": llm_report.get("summary", "No summary provided by LLM."),
        "status": llm_report.get("status", "ATTENTION"),
        "kpis": kpis,
        "suggestions": llm_report.get("suggestions", []),
        "details": {
            "sonar_vulnerabilities": {
                "total": sonar_vulns.get("total", 0),
                "by_severity": sonar_vulns.get("by_severity", {}),
                "examples": sonar_vulns.get("examples", []),
            },
            "sonar_hotspots": {
                "total": sonar_hotspots.get("total", 0),
                "by_category": sonar_hotspots.get("by_category", {}),
                "secrets_like": sonar_hotspots.get("secrets_like", 0),
                "examples": sonar_hotspots.get("examples", []),
            },
            "sonar_quality_gate": {
                "status": sonar_quality_gate.get("status", "UNKNOWN"),
                "conditions": sonar_quality_gate.get("conditions", []),
            },
            "sonar_measures": {
                "measures": sonar_measures.get("measures", []),
            },
            "checkstyle": checkstyle_details,
            "pmd": pmd_details,
            "spotbugs": spotbugs_details,
            "depcheck": depcheck_details,
            "gitleaks": gitleaks_details,
        },
    }

        # 8) Persist JSON
    Path("llm-report.json").write_text(
        json.dumps(enriched_report, indent=2),
        encoding="utf-8",
    )
    log("Saved llm-report.json")

    # 9) Generate PDF and send email with attachment
    pdf_path = Path("llm-report.pdf")
    generate_pdf_report(enriched_report, pdf_path)
    log(f"Saved {pdf_path}")

    send_email(enriched_report, reports, attachment_paths=[pdf_path])

    log("Done.")


if __name__ == "__main__":
    main()
