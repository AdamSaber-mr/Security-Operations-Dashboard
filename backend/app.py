"""Sentinel SOC — Flask API.

Serves the event feed, alerts, analytics, triage actions, attack launcher,
and an AI-style incident summary. All data is synthetic (see simulator.py).
"""
import time
from collections import Counter, defaultdict

from flask import Flask, jsonify, request
from flask_cors import CORS

import store
import engine
import simulator
from summary import build_summary

app = Flask(__name__)
CORS(app)


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "running": engine.CONFIG["running"], "time": time.time()})


@app.get("/api/events")
def events():
    since_id = int(request.args.get("since_id", 0))
    limit = min(int(request.args.get("limit", 100)), 500)
    return jsonify(store.get_events(since_id=since_id, limit=limit))


@app.get("/api/alerts")
def alerts():
    since_id = int(request.args.get("since_id", 0))
    status = request.args.get("status")
    limit = min(int(request.args.get("limit", 200)), 500)
    return jsonify(store.get_alerts(since_id=since_id, limit=limit, status=status))


@app.get("/api/alerts/<int:alert_id>")
def alert_detail(alert_id):
    a = store.get_alert(alert_id)
    if not a:
        return jsonify({"error": "not found"}), 404
    return jsonify(a)


@app.post("/api/alerts/<int:alert_id>/status")
def set_alert_status(alert_id):
    body = request.get_json(force=True, silent=True) or {}
    status = body.get("status")
    if status not in ("active", "acknowledged", "resolved", "false_positive"):
        return jsonify({"error": "invalid status"}), 400
    ok = store.update_alert_status(alert_id, status)
    if not ok:
        return jsonify({"error": "not found"}), 404
    return jsonify({"ok": True, "id": alert_id, "status": status})


@app.get("/api/metrics")
def metrics():
    return jsonify(engine.get_metrics())


@app.get("/api/analytics")
def analytics():
    window = int(request.args.get("window", 600))
    now = time.time()
    evs = store.get_events(since_ts=now - window, limit=10000)
    alerts_list = store.get_alerts(limit=500)

    # attacks over time (30s buckets)
    bucket = 30
    series = defaultdict(lambda: {"normal": 0, "attack": 0})
    for e in evs:
        b = int(e["ts"] // bucket) * bucket
        key = "attack" if e["label"] != "normal" else "normal"
        series[b][key] += 1
    timeline = [
        {"t": b, "normal": v["normal"], "attack": v["attack"]}
        for b, v in sorted(series.items())
    ]

    attack_types = Counter(e["label"] for e in evs if e["label"] != "normal")
    top_ips = Counter(
        e["source_ip"] for e in evs if e["label"] != "normal"
    ).most_common(8)
    severity = Counter(a["severity"] for a in alerts_list if a["status"] != "resolved")

    return jsonify({
        "timeline": timeline,
        "attack_types": [{"type": k, "count": v} for k, v in attack_types.most_common()],
        "top_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
        "severity": [{"severity": k, "count": v} for k, v in severity.items()],
        "totals": {
            "events": len(evs),
            "attack_events": sum(1 for e in evs if e["label"] != "normal"),
            "active_alerts": sum(1 for a in alerts_list if a["status"] == "active"),
        },
    })


@app.get("/api/scenarios")
def scenarios():
    return jsonify(list(simulator.SCENARIOS.keys()))


@app.post("/api/launch")
def launch():
    body = request.get_json(force=True, silent=True) or {}
    name = body.get("scenario")
    intensity = body.get("intensity")
    if name not in simulator.SCENARIOS:
        return jsonify({"error": "unknown scenario"}), 400
    result = engine.launch_attack(name, intensity)
    return jsonify(result)


@app.get("/api/config")
def get_config():
    return jsonify(engine.CONFIG)


@app.post("/api/config")
def set_config():
    body = request.get_json(force=True, silent=True) or {}
    for key in ("running", "intensity", "attack_ratio", "active_scenarios", "tick_seconds"):
        if key in body:
            engine.CONFIG[key] = body[key]
    return jsonify(engine.CONFIG)


@app.get("/api/summary")
def summary():
    window = int(request.args.get("window", 3600))
    return jsonify(build_summary(window))


def create_app(fresh=False):
    store.init_db(fresh=fresh)
    engine.start_background()
    return app


if __name__ == "__main__":
    import os
    fresh = os.environ.get("SENTINEL_FRESH", "1") == "1"
    create_app(fresh=fresh)
    app.run(host="127.0.0.1", port=5001, debug=False, threaded=True)
