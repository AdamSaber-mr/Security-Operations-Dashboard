"""Orchestrator: background loop that generates events, runs detection, stores alerts.

Deduplicates alerts so a sustained attack updates one alert rather than spamming.
"""
import threading
import time

import store
import simulator
from detection import AnomalyDetector, run_rules, evaluate

# runtime config (mutable from API)
CONFIG = {
    "running": True,
    "intensity": 1.0,
    "attack_ratio": 0.15,      # chance a tick injects a random attack
    "normal_per_tick": (3, 8),
    "active_scenarios": list(simulator.SCENARIOS.keys()),
    "tick_seconds": 2.0,
}

_anomaly = AnomalyDetector()
_lock = threading.Lock()
# key -> alert_id, for deduping active alerts within a cooldown window
_active_keys = {}
DEDUP_WINDOW = 90  # seconds
_last_train = 0
_metrics = {"precision": 1.0, "recall": 1.0, "true_positives": 0, "false_positives": 0,
            "attacks_total": 0, "attacks_detected": 0, "attacks_missed": 0}


USER_CENTRIC = {"brute_force", "impossible_travel"}


def _alert_key(a):
    # User-centric attacks dedup on the account (attacker may rotate IPs);
    # IP-centric attacks dedup on the source IP.
    if a["type"] in USER_CENTRIC:
        return (a["type"], a.get("user"))
    return (a["type"], a.get("source_ip"))


def _persist_alerts(alerts):
    """Insert new alerts, dedup against recently-active ones."""
    now = time.time()
    # expire old keys
    for k, (aid, ts) in list(_active_keys.items()):
        if now - ts > DEDUP_WINDOW:
            del _active_keys[k]
    new_count = 0
    for a in alerts:
        key = _alert_key(a)
        a["ts"] = now
        a["timestamp"] = a.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now))
        if key in _active_keys:
            continue  # already alerting on this; skip duplicate
        aid = store.insert_alert(a)
        _active_keys[key] = (aid, now)
        new_count += 1
    return new_count


def detect_over_recent():
    """Run rules + anomaly over the recent window and persist alerts."""
    global _last_train, _metrics
    recent = store.get_events(since_ts=time.time() - 120, limit=2000)
    if not recent:
        return
    alerts = run_rules(recent)

    # (re)train anomaly model periodically on recent traffic
    now = time.time()
    if now - _last_train > 20:
        _anomaly.train(recent)
        _last_train = now
    alerts += _anomaly.anomaly_alerts(recent)

    _persist_alerts(alerts)

    # rolling precision/recall over a wider window
    window = store.get_events(since_ts=time.time() - 300, limit=5000)
    active_alerts = store.get_alerts(limit=500)
    _metrics = evaluate(active_alerts, window)


def tick():
    events = []
    lo, hi = CONFIG["normal_per_tick"]
    import random
    for _ in range(random.randint(lo, hi)):
        events.append(simulator.make_normal_event())

    if CONFIG["active_scenarios"] and random.random() < CONFIG["attack_ratio"]:
        name = random.choice(CONFIG["active_scenarios"])
        attack_id, scenario, atk_events = simulator.launch_scenario(name, CONFIG["intensity"])
        store.register_attack(attack_id, scenario, len(atk_events))
        events += atk_events

    store.insert_events(events)
    detect_over_recent()


def launch_attack(name, intensity=None):
    """On-demand attack from the UI. Returns attack metadata."""
    attack_id, scenario, atk_events = simulator.launch_scenario(
        name, intensity or CONFIG["intensity"]
    )
    store.register_attack(attack_id, scenario, len(atk_events))
    store.insert_events(atk_events)
    detect_over_recent()
    return {"attack_id": attack_id, "scenario": scenario, "events": len(atk_events)}


def get_metrics():
    return dict(_metrics)


def _loop():
    while True:
        try:
            if CONFIG["running"]:
                tick()
        except Exception as exc:  # keep the loop alive
            print(f"[engine] tick error: {exc}")
        time.sleep(CONFIG["tick_seconds"])


def start_background():
    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t
