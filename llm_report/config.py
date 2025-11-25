# llm_report/config.py
import os
from pathlib import Path
from .utils import env

BASE = Path(".")

DRY_RUN = env("DRY_RUN", "false").lower() == "true"

PROJECT = env("CI_PROJECT_PATH", "local/project")
BRANCH = env("CI_COMMIT_REF_NAME", "local-branch")
COMMIT = env("CI_COMMIT_SHA", "local-sha")
PIPELINE_URL = env("CI_PIPELINE_URL", "http://local-pipeline")

LLM_API_KEY = env("LLM_API_KEY", required=True)
LLM_API_URL = env("LLM_API_URL", "https://api.openai.com/v1/chat/completions")
LLM_MODEL = env("LLM_MODEL", "gpt-4.1-mini")

SALTED_SMTP_PORT = env("SALTED_SMTP_PORT")
SMTP_HOST = env("SMTP_HOST")
SMTP_PORT = int(SALTED_SMTP_PORT[0:3])
SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_FROM = env("EMAIL_FROM")
EMAIL_TO = env("EMAIL_TO")

SONAR_HOST_URL    = env("SONAR_HOST_URL")
SONAR_PROJECT_KEY = env("SONAR_PROJECT_KEY")
SONAR_TOKEN       = env("SONAR_TOKEN")
SONAR_BRANCH      = env("SONAR_BRANCH", BRANCH)
SONAR_TOKEN_LLM       = env("SONAR_TOKEN_LLM")