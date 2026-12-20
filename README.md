# LLM Static Analysis Reporter

LLM-assisted aggregator for CI security and code-quality tools. The pipeline collects Checkstyle, PMD, SpotBugs/FindSecBugs, OWASP Dependency-Check, Gitleaks, and SonarQube data, then asks an LLM to craft a concise summary, generates a PDF, and optionally emails it.

```
 Checkstyle, PMD, SpotBugs ─┐
 Dependency-Check, Gitleaks ┼──► collect ──► LLM ──► llm-report.json
 SonarQube API ─────────────┘                        llm-report.pdf ──► email (optional)
```

## What it does
- Parses Maven-generated reports from `target/` and merges them with live SonarQube APIs (vulnerabilities, hotspots, quality gate, measures).
- Calls an LLM with a strict JSON prompt to classify overall status and propose remediation suggestions.
- Produces `llm-report.json` (structured) and `llm-report.pdf` (readable summary), and can send an email recap with attachments.

## Requirements
- Python 3.11+ and the packages in `llm_report/requirements.txt`.
- Reports produced in `target/`: `checkstyle-result.xml`, `pmd.xml`, `spotbugsXml.xml`, `dependency-check-report.json`, `gitleaks-report.json`.
- Network access to SonarQube (if SONAR_* variables are set) and the LLM endpoint.
- SMTP credentials if you want email delivery.

## Configuration
Environment variables (see `llm_report/config.py`):
- LLM: `LLM_API_KEY` (required), `LLM_API_URL` (default OpenAI), `LLM_MODEL` (default `gpt-4.1-mini`), `DRY_RUN` (`true` skips external calls and email).
- SonarQube: `SONAR_HOST_URL`, `SONAR_PROJECT_KEY`, `SONAR_TOKEN`, `SONAR_TOKEN_LLM`, `SONAR_BRANCH`.
- CI metadata (optional): `CI_PROJECT_PATH`, `CI_COMMIT_REF_NAME`, `CI_COMMIT_SHA`, `CI_PIPELINE_URL`.
- Email: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_FROM`, `EMAIL_TO`, `SALTED_SMTP_PORT`.

## Local run
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r llm_report/requirements.txt
export LLM_API_KEY=your_key_here
# Optional: set SONAR_* and SMTP_* if needed
python -m llm_report.main
```
Outputs land in the repo root as `llm-report.json` and `llm-report.pdf`. Email is sent only when SMTP variables are present and `DRY_RUN` is not `true`.

## CI pipeline (GitLab)
- `sonarqube-analysis`: build + SonarQube scan (artifacts in `target/`).
- `java-style-and-quality`: Checkstyle + PMD.
- `java-security-spotbugs`: SpotBugs/FindSecBugs.
- `owasp-dependency-check`: OWASP Dependency-Check JSON output.
- `gitleaks`: secrets scan.
- `llm-report`: installs Python deps, runs `python -m llm_report.main`, publishes artifacts `llm-report.json` (and PDF if generated).

## Limits
- The pipeline jobs only run on a branch named `sast`, and expect a Maven project with the report plugins configured.
- Scan results are sent to the LLM endpoint you configure. Check that this is allowed before using it on private code.
- The model can be wrong. Treat the report as a starting point, not as a decision.
