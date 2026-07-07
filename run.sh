#!/usr/bin/env bash
# Sentinel SOC — start backend (Flask) and frontend (Vite) together.
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"

echo "▶ Setting up backend…"
cd "$ROOT/backend"
if [ ! -d venv ]; then
  python3 -m venv venv
  ./venv/bin/pip install -q --upgrade pip
  ./venv/bin/pip install -q -r requirements.txt
fi

echo "▶ Setting up frontend…"
cd "$ROOT/frontend"
if [ ! -d node_modules ]; then
  npm install
fi

echo "▶ Starting backend on :5001 and frontend on :5173"
cd "$ROOT/backend"
SENTINEL_FRESH=1 ./venv/bin/python app.py &
BACK=$!
cd "$ROOT/frontend"
npm run dev &
FRONT=$!

trap "echo; echo 'Stopping…'; kill $BACK $FRONT 2>/dev/null" INT TERM
echo "✅ Open http://localhost:5173  (Ctrl-C to stop)"
wait
