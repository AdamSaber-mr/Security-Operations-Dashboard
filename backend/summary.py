"""Module 4 - AI Incident Summary.

Produces a plain-language, manager-readable summary of recent security activity.
Template-based NLG (no external LLM) so it runs fully offline and deterministically.
If an ANTHROPIC_API_KEY is present, it can optionally upgrade to an LLM summary.
"""
import os
import time
from collections import Counter, defaultdict

import store

SCENARIO_PHRASES = {
    "brute_force": "brute-force login attempts",
    "credential_stuffing": "credential-stuffing attempts",
    "port_scan": "endpoint/port scanning",
    "sqli": "SQL-injection probing",
    "impossible_travel": "impossible-travel logins",
    "anomaly": "anomalous traffic flagged by the ML model",
}

SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _facts(window):
    now = time.time()
    evs = store.get_events(since_ts=now - window, limit=20000)
    alerts = store.get_alerts(limit=1000)
    alerts = [a for a in alerts if now - a["ts"] <= window]

    attack_evs = [e for e in evs if e["label"] != "normal"]
    by_type = Counter(e["label"] for e in attack_evs)
    ips = Counter(e["source_ip"] for e in attack_evs)
    targeted_users = Counter(
        e["user"] for e in attack_evs if e["user"] not in ("-", None)
    )
    breaches = [
        e for e in evs
        if e["action"] == "login" and e["status_code"] == 200 and e["label"] != "normal"
    ]
    active_alerts = [a for a in alerts if a["status"] == "active"]
    worst = max((a["severity"] for a in alerts), key=lambda s: SEV_RANK.get(s, 0), default="low") if alerts else "none"

    return {
        "now": now, "window": window,
        "total_events": len(evs), "attack_events": len(attack_evs),
        "by_type": by_type, "ips": ips, "targeted_users": targeted_users,
        "breaches": breaches, "alerts": alerts, "active_alerts": active_alerts,
        "worst_severity": worst,
    }


def build_summary(window=3600):
    f = _facts(window)
    mins = int(window / 60)
    period = f"{mins} minutes" if mins < 60 else f"{mins // 60} hour(s)"

    if f["attack_events"] == 0:
        return {
            "headline": "All clear",
            "severity": "low",
            "summary": f"In the last {period}, {f['total_events']} events were observed and no "
                       f"attack activity was detected. No action required.",
            "bullets": [],
            "recommendations": ["Continue monitoring."],
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(f["now"])),
            "source": "template",
        }

    # Build narrative
    type_phrases = []
    for t, c in f["by_type"].most_common():
        phrase = SCENARIO_PHRASES.get(t, t)
        type_phrases.append(f"{phrase} ({c} events)")

    top_ips = f["ips"].most_common(3)
    ip_str = ", ".join(ip for ip, _ in top_ips)
    n_ips = len(f["ips"])

    top_users = f["targeted_users"].most_common(3)
    user_str = ", ".join(f"'{u}'" for u, _ in top_users) if top_users else "several accounts"

    breach_note = ""
    if f["breaches"]:
        breached_users = sorted({b["user"] for b in f["breaches"]})
        breach_note = (
            f" WARNING: {len(f['breaches'])} successful login(s) coincided with attack traffic "
            f"(accounts: {', '.join(breached_users)}) — possible account compromise."
        )

    headline = f"{f['attack_events']} attack events across {len(f['by_type'])} technique(s)"
    if f["breaches"]:
        headline = "Possible account compromise during active attacks"

    summary = (
        f"In the last {period}, the SOC recorded {f['total_events']} events, of which "
        f"{f['attack_events']} were malicious. Activity included "
        f"{'; '.join(type_phrases)}. Traffic originated from {n_ips} source IP(s), "
        f"led by {ip_str}. Most-targeted accounts: {user_str}.{breach_note} "
        f"{len(f['active_alerts'])} alert(s) are currently active; highest severity is "
        f"{f['worst_severity']}."
    )

    bullets = [f"{phrase}" for phrase in type_phrases]
    bullets.append(f"{n_ips} distinct source IP(s); top offender {top_ips[0][0]} "
                   f"({top_ips[0][1]} events)")
    if f["breaches"]:
        bullets.append(f"{len(f['breaches'])} successful login(s) during attacks — investigate immediately")

    recs = []
    if "brute_force" in f["by_type"] or "credential_stuffing" in f["by_type"]:
        recs.append("Enable rate-limiting and MFA on authentication; block offending IPs.")
    if "port_scan" in f["by_type"]:
        recs.append("Review perimeter exposure and block scanning IPs at the WAF/firewall.")
    if "sqli" in f["by_type"]:
        recs.append("Audit affected queries for parameterization and check for data exfiltration.")
    if "impossible_travel" in f["by_type"]:
        recs.append("Challenge suspicious sessions with MFA and review account activity.")
    if f["breaches"]:
        recs.insert(0, "Force password resets and terminate sessions on compromised accounts.")
    if not recs:
        recs.append("Investigate flagged anomalies and correlate with other signals.")

    return {
        "headline": headline,
        "severity": f["worst_severity"],
        "summary": summary,
        "bullets": bullets,
        "recommendations": recs,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(f["now"])),
        "source": "template",
    }
