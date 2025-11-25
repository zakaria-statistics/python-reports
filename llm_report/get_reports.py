# llm_report/reports.py
from pathlib import Path
from .utils import log
from .config import BASE

def read_file(path: Path, max_chars: int = 12000) -> str | None:
    if not path.is_file():
        log(f"WARN: report not found: {path}")
        return None
    text = path.read_text(encoding="utf-8", errors="ignore")
    return text

def collect_reports() -> list[dict]:
    candidates = [
        ("checkstyle", "Checkstyle code style report", BASE / "target" / "checkstyle-result.xml"),
        ("pmd", "PMD static analysis report", BASE / "target" / "pmd.xml"),
        ("spotbugs", "SpotBugs/FindSecBugs report", BASE / "target" / "spotbugsXml.xml"),
        ("depcheck", "OWASP Dependency-Check vulnerability report (JSON)", BASE / "target" / "dependency-check-report.json"),
        ("gitleaks", "Gitleaks secrets detection report", BASE / "target" / "gitleaks-report.json"),
    ]

    reports = []
    for key, description, path in candidates:
        content = read_file(path)
        if content is None:
            continue
        reports.append({
            "key": key,
            "description": description,
            "path": str(path),
            "content": content,
        })

    log(f"Collected {len(reports)} file-based reports for LLM.")
    return reports
