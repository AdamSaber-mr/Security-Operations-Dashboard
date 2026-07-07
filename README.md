# 🛡️ Sentinel SOC — Security Operations Dashboard

A real-time, **defensive / blue-team** Security Operations Center dashboard. It simulates
realistic attack traffic against a **mock target**, runs a **detection engine** (rules + machine
learning) over the event stream, and visualizes live alerts, incidents, and analytics in a
dark "SOC console" UI.

> **Ethics & scope:** This is a self-contained, educational project. The attack simulator
> generates **synthetic** events against an **in-memory mock target**. It never sends real
> network traffic to, scans, or attacks any real host or service. The goal is to learn what
> attacks look like at the log level and how to detect them.

> _Add a screenshot at `docs/dashboard.png` to show the live console here._

---

## What it does

| Module | Description |
|--------|-------------|
| **1 · Attack Simulator** | Streams labeled events mixing normal traffic with 5 attack scenarios. Every event carries ground-truth labels for evaluation. |
| **2 · Detection Engine** | Rule-based detection **+** an Isolation Forest anomaly layer, combined into a severity score. Tracks precision/recall vs. the labels. |
| **3 · Live SOC Dashboard** | Live event feed, active-alerts panel, click-through incident detail, analytics charts, triage actions, and an on-demand "launch attack" control. |
| **4 · AI Incident Summary** | Turns raw events into a plain-language, manager-readable summary — the tech→business bridge. |

### Detected attack scenarios
- **Brute force** — many failed logins on one account from a few IPs.
- **Credential stuffing** — failed logins across many accounts from one IP.
- **Port / endpoint scan** — one IP probing many distinct endpoints rapidly.
- **SQL-injection probing** — requests carrying suspicious SQL payloads.
- **Impossible travel** — the same user logging in from far-apart countries minutes apart.
- **ML anomalies** — Isolation Forest flags source IPs whose behavior deviates from baseline.

---

## Architecture

```
 Attack Simulator ──▶ SQLite event store ──▶ Detection Engine ──▶ Alerts
  (synthetic,          (events + alerts)      rules + Isolation      │
   labeled events)                            Forest, severity       ▼
        ▲                                                      Flask REST API
        │ launch on demand                                           │
        └──────────────────── React dashboard (polling) ◀────────────┘
```

- **Backend:** Python + Flask, scikit-learn (Isolation Forest), SQLite. A background thread
  ticks every ~2s: generates events, runs detection, persists deduplicated alerts.
- **Frontend:** React + Vite + Recharts, polling the API every 2s for a live feel.

---

## Running it

**One command** (sets up both venv + node_modules on first run):

```bash
./run.sh
```

Then open **http://localhost:5173**.

<details>
<summary>Manual setup</summary>

```bash
# Backend
cd backend
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python app.py            # serves API on :5001

# Frontend (new terminal)
cd frontend
npm install && npm run dev          # serves UI on :5173 (proxies /api → :5001)
```
</details>

---

## API reference

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/events?limit=` | Recent events (live feed) |
| GET | `/api/alerts?status=` | Alerts, optionally filtered by status |
| GET | `/api/alerts/<id>` | One alert with its evidence events |
| POST | `/api/alerts/<id>/status` | Triage: `acknowledged` / `resolved` / `false_positive` |
| GET | `/api/analytics` | Timeline, attack-type breakdown, top IPs, severity mix |
| GET | `/api/metrics` | Precision / recall / false positives vs. ground truth |
| GET | `/api/summary` | AI incident summary |
| GET | `/api/scenarios` | Available attack scenarios |
| POST | `/api/launch` | Fire a scenario on demand `{ "scenario": "brute_force" }` |
| GET/POST | `/api/config` | Read/update simulation config (pause, intensity, mix) |

---

## What I learned building this

- **What attacks look like at the event level** — the log signatures that distinguish brute
  force from credential stuffing from scanning.
- **Detection engineering trade-offs** — rules are precise but brittle; ML catches novel
  outliers but generates false positives. The **precision/recall panel** makes *alert fatigue*
  concrete: lower precision means analysts chase more noise.
- **Severity triage & incident thinking** — turning a pile of events into a ranked, actionable
  alert with evidence and a recommended response.
- **The attacker/defender dynamic** — building both the offense (simulator) and the defense
  (detection engine) clarifies why each detection rule exists.

---

## Tech stack
Python · Flask · scikit-learn · SQLite · React · Vite · Recharts
