# llm_report/utils.py
import os

def env(name, default=None, required=False):
    v = os.environ.get(name, default)
    if required and v is None:
        raise SystemExit(f"[llm-report] Missing required env var {name}")
    return v

def log(msg: str):
    print(f"[llm-report] {msg}", flush=True)
