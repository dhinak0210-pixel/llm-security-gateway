# LLM Security Gateway
A defensive FastAPI proxy that checks prompts and replies between users and an LLM.

## Stack (free only)
Python 3.11, FastAPI, httpx, Ollama (default LLM), Hugging Face
protectai/deberta-v3-base-prompt-injection-v2, Presidio, SQLite, Streamlit, pytest, ruff.

## Layout
app/main.py, app/config.py, app/detectors/, app/logging_db.py, dashboard/, eval/, tests/
