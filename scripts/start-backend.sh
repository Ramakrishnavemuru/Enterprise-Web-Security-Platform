#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/../backend"
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
