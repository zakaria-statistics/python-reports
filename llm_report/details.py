# llm_report/details.py
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from .utils import log

MAX_EXAMPLES = 10


def _load_xml(path: str | Path) -> ET.Element | None:
    try:
        return ET.parse(path).getroot()
    except Exception as e:
        log(f"Failed to parse XML {path}: {e}")
        return None


def _load_json(path: str | Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as e:
        log(f"Failed to parse JSON {path}: {e}")
        return None


def extract_checkstyle_details(reports: list[dict]) -> dict:
    """
    Return KPIs + example Checkstyle violations.

    Structure:
    {
      "total": int,
      "by_severity": { "error": n, "warning": n, "info": n, "other": n },
      "by_rule": { "com.puppycrawl.tools...": n, ... },
      "examples": [ { file, line, column, severity, rule, message }, ... ],
    }
    """
    checkstyle_report = next((r for r in reports if r["key"] == "checkstyle"), None)
    if not checkstyle_report:
        log("Checkstyle: no report with key 'checkstyle' found in reports.")
        return {
            "total": 0,
            "by_severity": {},
            "by_rule": {},
            "examples": [],
        }

    root = _load_xml(checkstyle_report["path"])
    if root is None:
        return {
            "total": 0,
            "by_severity": {},
            "by_rule": {},
            "examples": [],
        }

    total = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    examples: list[dict] = []

    for file_el in root.findall("file"):
        file_name = file_el.get("name")
        for err in file_el.findall("error"):
            total += 1
            sev = err.get("severity", "other")
            by_severity[sev] = by_severity.get(sev, 0) + 1

            rule = err.get("source", "unknown")
            by_rule[rule] = by_rule.get(rule, 0) + 1

            if sev in ("error", "warning"):
                examples.append(
                    {
                        "file": file_name,
                        "line": int(err.get("line", "0") or 0),
                        "column": int(err.get("column", "0") or 0),
                        "severity": sev,
                        "rule": rule,
                        "message": err.get("message", ""),
                    }
                )
    log(
        f"Checkstyle: total={total}, by_severity={by_severity}, "
        f"by_rule_top={sorted(by_rule.items(), key=lambda kv: kv[1], reverse=True)[:3]}"
    )

    return {
        "total": total,
        "by_severity": by_severity,
        "by_rule": by_rule,
        "examples": examples,
    }

def extract_pmd_details(reports: list[dict]) -> dict:
    """
    Return KPIs + example PMD violations (handles XML namespaces).

    Structure:
    {
      "total": int,
      "by_priority": { 1: n, 2: n, ... },
      "by_ruleset": { "Best Practices": n, ... },
      "examples": [ { file, line, rule, priority, category, message }, ... ],
    }
    """
    pmd_report = next((r for r in reports if r["key"] == "pmd"), None)
    if not pmd_report:
        log("PMD: no report with key 'pmd' found in reports.")
        return {
            "total": 0,
            "by_priority": {},
            "by_ruleset": {},
            "examples": [],
        }
    
    root = _load_xml(pmd_report["path"])
    if root is None:
        return {
            "total": 0,
            "by_priority": {},
            "by_ruleset": {},
            "examples": [],
        }
    
    total = 0
    by_priority: dict[int, int] = {}
    by_ruleset: dict[str, int] = {}
    examples: list[dict] = []

    for file_el in root.findall(".//{*}file"):
        file_name = file_el.get("name")
        for v in file_el.findall("{*}violation"):
            total += 1
            priority = int(v.get("priority", "0") or 0)
            by_priority[priority] = by_priority.get(priority, 0) + 1

            ruleset = v.get("ruleset", "unknown")
            by_ruleset[ruleset] = by_ruleset.get(ruleset, 0) + 1

            if priority <= 3:
                examples.append(
                    {
                        "file": file_name,
                        "line": int(v.get("beginline", "0") or 0),
                        "rule": v.get("rule", ""),
                        "priority": priority,
                        "category": ruleset,
                        "message": (v.text or "").strip(),
                    }
                )

    log(
        f"PMD: found {total} violations, by_priority={by_priority}, "
        f"by_ruleset_top={sorted(by_ruleset.items(), key=lambda kv: kv[1], reverse=True)[:3]}"
    )

    return {
        "total": total,
        "by_priority": by_priority,
        "by_ruleset": by_ruleset,
        "examples": examples,
    }

def extract_spotbugs_details(reports: list[dict]) -> dict:
    """
    Return KPIs + example SpotBugs issues.

    Structure:
    {
      "total": int,
      "by_priority": { 1: n, 2: n, 3: n, ... },
      "by_category": { "CORRECTNESS": n, "SECURITY": n, ... },
      "examples": [ { type, category, priority, file, line, message }, ... ],
    }
    """
    spotbugs_report = next((r for r in reports if r["key"] == "spotbugs"), None)
    if not spotbugs_report:
        log("SpotBugs: no report with key 'spotbugs' found in reports.")
        return {
            "total": 0,
            "by_priority": {},
            "by_category": {},
            "examples": [],
        }

    root = _load_xml(spotbugs_report["path"])
    if root is None:
        return {
            "total": 0,
            "by_priority": {},
            "by_category": {},
            "examples": [],
        }

    total = 0
    by_priority: dict[int, int] = {}
    by_category: dict[str, int] = {}
    examples: list[dict] = []

    for bug in root.findall(".//BugInstance"):
        total += 1

        bug_type = bug.get("type", "")
        priority = int(bug.get("priority", "0") or 0)
        by_priority[priority] = by_priority.get(priority, 0) + 1

        category = bug.get("category", "unknown")
        by_category[category] = by_category.get(category, 0) + 1

        message = (
            bug.findtext("./{*}LongMessage")
            or bug.findtext("./{*}ShortMessage")
            or ""
        ).strip()

        src = bug.find(".//{*}SourceLine[@primary='true']")
        if src is not None:
            src = bug.find(".//{*}SourceLine")
        
        if src is not None:
            file_name = src.get("sourcepath") or src.get("sourcfile")
            line = int(src.get("start") or 0)

        else:
            file_name = None
            line = 0
        
        if priority <= 1:
            examples.append(
                {
                    "type": bug_type,
                    "category": category,
                    "priority": priority,
                    "file": file_name,
                    "line": line,
                    "message": message,
                }
            )
    
    log(
        f"SpotBugs: total={total}, by_priority={by_priority}, "
        f"by_category_top={sorted(by_category.items(), key=lambda kv: kv[1], reverse=True)[:3]}"
    )
    
    return {
        "total": total,
        "by_priority": by_priority,
        "by_category": by_category,
        "examples": examples,
    }

def extract_depcheck_details(reports: list[dict]) -> dict:
    """
    Return KPIs + example Dependency-Check vulnerabilities.

    Structure:
    {
      "total_vulns": int,
      "by_severity": { "CRITICAL": n, "HIGH": n, ... },
      "examples": [
        { "dependency", "version", "severity", "cve", "cvss", "description" }, ...
      ],
    }
    """
    depcheck_report = next((r for r in reports if r["key"] == "depcheck"), None)
    if not depcheck_report:
        log("Dependency-Check: no report with key 'depcheck' found in reports.")
        return {
            "total_vulns": 0,
            "by_severity": {},
            "examples": [],
        }

    data = _load_json(depcheck_report["path"])
    if data is None:
        return {
            "total_vulns": 0,
            "by_severity": {},
            "examples": [],
        }

    total_vulns = 0
    by_severity: dict[str, int] = {}
    examples: list[dict] = []

    for dep in data.get("dependencies", []):
        file_name = dep.get("fileName") or dep.get("file")
        version = dep.get("version")
        for vuln in dep.get("vulnerabilities", []):
            total_vulns += 1
            severity = vuln.get("severity", "UNKNOWN")
            by_severity[severity] = by_severity.get(severity, 0) + 1

            cve = vuln.get("name") or vuln.get("id")
            cvss = vuln.get("cvssScore") or (
                vuln.get("cvssv3") or {}
            ).get("baseScore")
            description = vuln.get("description", "")

            if severity in ("CRITICAL", "HIGH"):
                examples.append(
                    {
                        "dependency": file_name,
                        "version": version,
                        "severity": severity,
                        "cve": cve,
                        "cvss": cvss,
                        "description": description,
                    }
                )
        
    log(
        f"DepCheck: total_vulns={total_vulns}, by_severity={by_severity}, {examples}"
    )

    return {
        "total_vulns": total_vulns,
        "by_severity": by_severity,
        "examples": examples,
    }


def extract_gitleaks_details(reports: list[dict]) -> dict:
    """
    Return KPIs + example secrets from Gitleaks JSON report sorted by date.

    Structure:
    {
      "total": int,
      "by_rule": { "sonar-api-token": n, ... },
      "by_file": { ".gitlab-ci.yml": n, ... },
      "examples": [
        { "rule", "description", "file", "line", "secret_type" }, ...
      ],
    }
    """
    gitleaks_report = next((r for r in reports if r["key"] == "gitleaks"), None)
    if not gitleaks_report:
        log("Gitleaks: no report with key 'gitleaks' found in reports.")
        return {
            "total": 0,
            "by_rule": {},
            "by_file": {},
            "examples": [],
        }

    leaks = _load_json(gitleaks_report["path"])
    if leaks is None:
        return {
            "total": 0,
            "by_rule": {},
            "by_file": {},
            "examples": [],
        }

    total = 0
    by_rule: dict[str, int] = {}
    by_file: dict[str, int] = {}
    examples: list[dict] = []

    # 🔹 Sort leaks "historically" = newest first by Date if available
    def _leak_sort_key(leak: dict):
        # Date is ISO-like string: "2025-11-15T15:35:19Z"
        # we keep it as string; lexical order still works for ISO 8601
        return leak.get("Date") or ""

    leaks_sorted = sorted(leaks, key=_leak_sort_key, reverse=True)

    for leak in leaks_sorted:
        if not isinstance(leak, dict):
            continue
        total += 1

        # Map your actual keys (capitalized) + fallback for other variants
        rule = leak.get("RuleID") or leak.get("rule") or leak.get("Rule")
        description = leak.get("Description") or leak.get("description")
        file_ = leak.get("File") or leak.get("file") or leak.get("path")
        line = leak.get("StartLine") or leak.get("line") or leak.get("Line")
        tags = leak.get("Tags") or leak.get("tags")
        commit = leak.get("Commit") or leak.get("commit") or leak.get("CommitHash")
        author = leak.get("Author") or leak.get("author")
        date = leak.get("Date") or leak.get("date")

        if isinstance(tags, list):
            secret_type = ",".join(str(t) for t in tags)
        else:
            secret_type = tags

        # Skip only completely useless entries
        # if not (rule or description or file_):
        #     continue

        examples.append(
            {
                "rule": rule,
                "description": description,
                "file": file_,
                "line": line,
                "secret_type": secret_type,
                "commit": commit,
                "author": author,
                "date": date,
            }
        )

    log(
        f"Gitleaks: total={total}, by_rule_top="
        f"{sorted(by_rule.items(), key=lambda kv: kv[1], reverse=True)[:3]}, "
        f"by_file_top={sorted(by_file.items(), key=lambda kv: kv[1], reverse=True)[:3]}, "
        f"examples={len(examples)}"
    )

    return {
        "total": total,
        "by_rule": by_rule,
        "by_file": by_file,
        "examples": examples,
    }
