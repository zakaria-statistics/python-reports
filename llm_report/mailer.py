# llm_report/mailer.py
import textwrap
import smtplib
from pathlib import Path
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication

from .config import (
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USER,
    SMTP_PASS,
    EMAIL_FROM,
    EMAIL_TO,
    PROJECT,
    BRANCH,
    COMMIT,
    PIPELINE_URL,
    DRY_RUN,
)
from .utils import log


def _short_desc(d: str | None, max_len: int = 200) -> str:
    """
    Take the first line of a description and truncate it to max_len chars.
    """
    if not d:
        return ""
    first_line = d.strip().splitlines()[0]
    if len(first_line) > max_len:
        return first_line[:max_len] + "..."
    return first_line


def send_email(
        report: dict, 
        reports_used: list[dict], 
        attachment_paths: list[Path] | None = None,
) -> None:
    """
    Build and send the email summary.

    report structure (from main.py):
    {
      "summary": str,
      "status": str,
      "kpis": {...},
      "suggestions": [...],
      "details": {
         "checkstyle": { "total": ..., "examples": [...] , ... },
         "pmd": { ... },
         "spotbugs": { ... },
         "depcheck": { ... },
         "gitleaks": { ... },
         "sonar_vulnerabilities": { "total": ..., "examples": [...], ... },
         "sonar_hotspots": { "total": ..., "examples": [...], ... },
         "sonar_quality_gate": { ... },
         "sonar_measures": { ... },
      }
    }
    """

    if not (SMTP_HOST and SMTP_USER and SMTP_PASS and EMAIL_FROM and EMAIL_TO):
        log("Email config incomplete (SMTP_* or EMAIL_* missing). Skipping email.")
        return

    subject = f"[CI Report] {PROJECT} ({BRANCH}) - {report.get('status', 'UNKNOWN')}"
    k = report.get("kpis", {}) or {}

    # ---- Extract details / examples per tool from report['details'] ----
    details = report.get("details", {}) or {}

    checkstyle = details.get("checkstyle") or {}
    pmd = details.get("pmd") or {}
    spotbugs = details.get("spotbugs") or {}
    depcheck = details.get("depcheck") or {}
    gitleaks = details.get("gitleaks") or {}
    sonar_vulns = details.get("sonar_vulnerabilities") or {}
    sonar_hotspots = details.get("sonar_hotspots") or {}
    sonar_quality_gate = details.get("sonar_quality_gate") or {}
    sonar_measures = details.get("sonar_measures") or {}

    checkstyle_examples = checkstyle.get("examples", []) or []
    pmd_examples = pmd.get("examples", []) or []
    spotbugs_examples = spotbugs.get("examples", []) or []
    dep_examples = depcheck.get("examples", []) or []
    gitleaks_examples = gitleaks.get("examples", []) or []
    sonar_vuln_examples = sonar_vulns.get("examples", []) or []
    sonar_hotspot_examples = sonar_hotspots.get("examples", []) or []
    sonar_quality_gate_conditions = sonar_quality_gate.get("conditions", []) or []
    sonar_measures_list = sonar_measures.get("measures", []) or []

        # ---- Build lines for SonarQube vulnerabilities ----
    sonar_vuln_total = sonar_vulns.get("total", 0)
    sonar_vuln_lines: list[str] = []
    for v in sonar_vuln_examples:
        component = v.get("file") or v.get("component") or ""
        # Sonar components are often like "projectKey:src/main/.../MyClass.java"
        file_path = component.split(":", 1)[-1] if ":" in component else component
        sev = v.get("severity")
        rule_full = v.get("rule") or ""
        rule_short = rule_full.split(":")[-1] if rule_full else ""
        line = v.get("line") or "?"
        msg = _short_desc(v.get("message"), 160)
        author = v.get("author") or "n/a"
        created = v.get("creationDate") or "n/a"

        sonar_vuln_lines.append(
            f"- [{sev}] {file_path}:{line} ({rule_short}) – {msg} "
            f"[author={author}, created={created}]"
        )

    if sonar_vuln_lines:
        sonar_vuln_block = (
            f"Top {len(sonar_vuln_examples)} of {sonar_vuln_total} unresolved vulnerabilities:\n        "
            + "\n        ".join(sonar_vuln_lines)
        )
    else:
        sonar_vuln_block = "None"


    # ---- Build lines for SonarQube hotspots ----
    sonar_hotspot_total = sonar_hotspots.get("total", 0)
    sonar_hotspot_lines: list[str] = []
    for h in sonar_hotspot_examples:
        component = h.get("file") or h.get("component") or ""
        file_path = component.split(":", 1)[-1] if ":" in component else component
        category = h.get("category") or "Unknown"
        line = h.get("line") or "?"
        msg = _short_desc(h.get("message"), 160)
        prob = h.get("vulnerabilityProbability") or "n/a"

        sonar_hotspot_lines.append(
            f"- [{category}] {file_path}:{line} – {msg} (prob={prob})"
        )

    if sonar_hotspot_lines:
        sonar_hotspot_block = (
            f"Top {len(sonar_hotspot_examples)} of {sonar_hotspot_total} hotspots TO_REVIEW:\n        "
            + "\n        ".join(sonar_hotspot_lines)
        )
    else:
        sonar_hotspot_block = "None"


    # --- Build lines for SonarQube Quality Gate ----
    if sonar_quality_gate_conditions:
        qg_lines: list[str] = []

        for c in sonar_quality_gate_conditions:
            metric = c.get("metric") or "unknown-metric"
            cond_status = c.get("status") or "UNKNOWN"
            actual_value = c.get("value") or "n/a"
            operator = c.get("operator") or ""
            error_thr = c.get("errorThreshold") or ""

            # Build human-readable condition description
            if operator == "GT":
                expected_expr = f"> {error_thr}"
            elif operator == "LT":
                expected_expr = f"< {error_thr}"
            elif operator == "GTE":
                expected_expr = f">= {error_thr}"
            elif operator == "LTE":
                expected_expr = f"<= {error_thr}"
            else:
                expected_expr = error_thr
            
            qg_lines.append(
                f"- {metric}: status={cond_status}, actual={actual_value}, expected={expected_expr}"
            )

        quality_gate_block = (
            f"Quality Gate conditions = {len(sonar_quality_gate_conditions)}:\n       "
            + "\n        ".join(qg_lines)
        )
    else:
        quality_gate_block = "None"

    # ---- Build lines for SonarQube Measures ----
    if sonar_measures_list:
        measures_lines = []
        for m in sonar_measures_list:
            metric = m.get("metric") or "unknown-metric"
            value = m.get("value") or "n/a"
            measures_lines.append(f"- {metric}: {value}")
        measures_block = (
            f"SonarQube Measures = {len(sonar_measures_list)}:\n        "
            + "\n        ".join(measures_lines)
        )
    else:
        measures_block = "None"


    # ---- Build lines for Checkstyle ----
    cs_total = checkstyle.get("total", 0)
    if checkstyle_examples:
        cs_lines = [
            f"- {e.get('file')}:{e.get('line')} "
            f"[{e.get('severity')}] {e.get('rule')} – {_short_desc(e.get('message'), 160)}"
            for e in checkstyle_examples
        ]
        checkstyle_block = (
            f"Top {len(checkstyle_examples)} of {cs_total} Checkstyle issues:\n        "
            + "\n        ".join(cs_lines)
        )
    else:
        checkstyle_block = "None"


    # ---- Build lines for PMD ----
    pmd_total = pmd.get("total", 0)
    if pmd_examples:
        pmd_lines = []
        for e in pmd_examples:
            category = e.get("category") or e.get("ruleset") or "unknown-ruleset"
            pmd_lines.append(
                f"- {e.get('file')}:{e.get('line')} "
                f"[P{e.get('priority')}/{category}] {e.get('rule')} – "
                f"{_short_desc(e.get('message'), 160)}"
            )
        pmd_block = (
            f"Top {len(pmd_examples)} of {pmd_total} PMD violations:\n        "
            + "\n        ".join(pmd_lines)
        )
    else:
        pmd_block = "None"


    # ---- Build lines for SpotBugs ----
    spotbugs_total = spotbugs.get("total", 0)
    if spotbugs_examples:
        sb_lines = []
        for e in spotbugs_examples:
            category = e.get("category") or "UnknownCat"
            bug_type = e.get("type") or "UnknownType"
            prio = e.get("priority")
            cwe = e.get("cweid")
            cwe_str = f", CWE-{cwe}" if cwe else ""
            sb_lines.append(
                f"- {e.get('file')}:{e.get('line')} "
                f"[{category}/{bug_type}, P{prio}{cwe_str}] | "
                f"{_short_desc(e.get('message'), 160)}"
            )
        spotbugs_block = (
            f"Top {len(spotbugs_examples)} of {spotbugs_total} SpotBugs issues:\n        "
            + "\n        ".join(sb_lines)
        )
    else:
        spotbugs_block = "None"


    # ---- Build lines for Dependency-Check ----
    dep_total = depcheck.get("total_vulns", 0)
    if dep_examples:
        dep_lines = []
        for e in dep_examples:
            dep_name = e.get("dependency")
            version = e.get("version") or ""
            sev = e.get("severity")
            cve = e.get("cve")
            cvss = e.get("cvss")
            desc = _short_desc(e.get("description"), 200)
            dep_lines.append(
                f"- [{sev}] {dep_name} {version} | {cve} (CVSS={cvss}) – {desc}"
            )
        dep_block = (
            f"Top {len(dep_examples)} of {dep_total} Dependency-Check vulnerabilities:\n        "
            + "\n        ".join(dep_lines)
        )
    else:
        dep_block = "None"


    # ---- Build lines for Gitleaks ----
    gitleaks_total = gitleaks.get("total", 0)
    if gitleaks_examples:
        gl_lines = []
        for e in gitleaks_examples:
            file_ = e.get("file")
            line = e.get("line") or "?"
            rule = e.get("rule")
            secret_type = e.get("secret_type") or ""
            commit = e.get("commit") or "n/a"
            author = e.get("author") or "n/a"
            date = e.get("date") or "n/a"
            desc = _short_desc(e.get("description"), 200)
            type_str = f" / {secret_type}" if secret_type else ""
            gl_lines.append(
                f"- {file_}:{line} [{rule}{type_str}] | {commit} | {author} | {date} | {desc}"
            )
        gitleaks_block = (
            f"Top {len(gitleaks_examples)} of {gitleaks_total} secrets findings:\n        "
            + "\n        ".join(gl_lines)
        )
    else:
        gitleaks_block = "None"


    # ---- Suggestions block ----
    suggestions_list = report.get("suggestions", []) or []
    suggestions_block = (
        "- " + "\n        - ".join(suggestions_list) if suggestions_list else "None"
    )

    # ---- Build email body ----
    body = textwrap.dedent(
        f"""
        Project: {PROJECT}
        Branch: {BRANCH}
        Commit: {COMMIT}
        Pipeline: {PIPELINE_URL}

        Status: {report.get("status", "UNKNOWN")}

        Summary:
        {report.get("summary", "")}

        KPIs:
        - Checkstyle issues: {k.get("checkstyle_issues")}
        - PMD issues: {k.get("pmd_issues")}
        - SpotBugs issues: {k.get("spotbugs_issues")}
        - Dependency vulns: critical={k.get("dep_critical")}, high={k.get("dep_high")}, medium={k.get("dep_medium")}, low={k.get("dep_low")}
        - Secrets findings (Gitleaks): {k.get("secrets_findings")}
        - SonarQube vulnerabilities: BLOCKER={k.get("sonar_blocker")}, CRITICAL={k.get("sonar_critical")}, MAJOR={k.get("sonar_major")}, MINOR={k.get("sonar_minor")}, INFO={k.get("sonar_info")}
        - SonarQube Security Hotspots: total={k.get("sonar_hotspots_total")}, secrets-related={k.get("sonar_hotspots_secrets")}
        - SonarQube Quality Gate status: {k.get("quality_gate_status")}
        - SonarQube Measures count: {k.get("sonar_measures")}

        Suggestions:
        {suggestions_block}

        Details (technical):

        SonarQube vulnerabilities (examples):
        {sonar_vuln_block}

        SonarQube Security Hotspots (examples):
        {sonar_hotspot_block}

        SonarQube Quality Gate:
        {quality_gate_block}

        SonarQube Measures:
        {measures_block}

        Checkstyle (examples):
        {checkstyle_block}

        PMD (examples):
        {pmd_block}

        SpotBugs (examples):
        {spotbugs_block}

        Dependency-Check (examples):
        {dep_block}

        Gitleaks (examples):
        {gitleaks_block}

        Reports analysed:
        """
    ).strip() + "\n        " + "\n        ".join(
        f"- {r['key']} ({r['path']})" for r in reports_used
    )



    # Multipart message
    msg = MIMEMultipart()
    msg["Subject"] = subject
    msg["From"] = EMAIL_FROM
    msg["To"] = EMAIL_TO

    # Attach the plain-text body
    msg.attach(MIMEText(body, "plain", "utf-8"))

    # Attach PDFs if any
    attachment_paths = attachment_paths or []
    for p in attachment_paths:
        p = Path(p)
        if not p.exists():
            log(f"Attachment not found, skipping: {p}")
            continue

        with p.open("rb") as f:
            part = MIMEApplication(f.read(), _subtype="pdf")
            part.add_header("Content-Disposition", "attachment", filename=p.name)
            msg.attach(part)
        log(f"Attached PDF: {p}")

    if DRY_RUN:
        log("DRY_RUN=true: would send email with:")
        log(f"Subject: {subject}")
        log(f"Body:\n{body}")
        log(f"Attachments: {[str(p) for p in attachment_paths]}")
        return

    log(f"Sending email to {EMAIL_TO} via {SMTP_HOST}:{SMTP_PORT} ...")
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
        smtp.starttls()
        smtp.login(SMTP_USER, SMTP_PASS)
        smtp.sendmail(
            EMAIL_FROM,
            [addr.strip() for addr in EMAIL_TO.split(",")],
            msg.as_string(),
        )
    log("Email sent.")
