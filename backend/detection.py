"""Module 2 - Detection Engine: rule-based + Isolation Forest anomaly detection.

Consumes labeled events, emits alerts with severity, evidence, and recommendation.
Tracks precision/recall against ground-truth labels.
"""
import re
import time
from collections import defaultdict
from datetime import datetime, timezone

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    HAVE_SKLEARN = True
except ImportError:  # graceful degradation if sklearn missing
    HAVE_SKLEARN = False

# --- Rule thresholds --------------------------------------------------------
WINDOW = 60  # seconds
BRUTE_FORCE_FAILS = 8       # failed logins for one user
STUFFING_ACCOUNTS = 6       # distinct accounts failed from one IP
SCAN_ENDPOINTS = 8          # distinct endpoints from one IP
SQLI_PATTERNS = [
    r"'\s*or\s*'?\d*'?\s*=\s*'?\d", r"union\s+select", r"drop\s+table",
    r"sleep\s*\(", r"--", r"'\s*--", r"or\s+1\s*=\s*1", r"'='",
]
SQLI_RE = re.compile("|".join(SQLI_PATTERNS), re.IGNORECASE)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

RECOMMENDATIONS = {
    "brute_force": "Lock the targeted account, enable rate-limiting and MFA, and block the source IP(s).",
    "credential_stuffing": "Block the source IP, force password resets on hit accounts, and require MFA.",
    "port_scan": "Block the scanning IP at the firewall/WAF and review exposure of probed endpoints.",
    "sqli": "Block the IP, parameterize the affected queries, and audit for data exfiltration.",
    "impossible_travel": "Challenge the session with MFA, suspend the account, and review recent activity.",
    "anomaly": "Investigate the source IP's recent activity; correlate with other signals before acting.",
}


def _now_iso():
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _severity_for(count, thresholds):
    lo, med, hi = thresholds
    if count >= hi:
        return "critical"
    if count >= med:
        return "high"
    if count >= lo:
        return "medium"
    return "low"


def run_rules(events):
    """events: list of event dicts (recent window). Returns list of alert dicts."""
    alerts = []
    now = time.time()
    recent = [e for e in events if now - e["ts"] <= WINDOW]

    # Brute force: failed logins per user
    fails_by_user = defaultdict(list)
    for e in recent:
        if e["action"] == "login" and e["status_code"] in (401, 403):
            fails_by_user[e["user"]].append(e)
    for user, evs in fails_by_user.items():
        if len(evs) >= BRUTE_FORCE_FAILS:
            ips = sorted({e["source_ip"] for e in evs})
            breached = any(
                e2["user"] == user and e2["action"] == "login" and e2["status_code"] == 200
                for e2 in recent
            )
            sev = _severity_for(len(evs), (BRUTE_FORCE_FAILS, 20, 35))
            if breached:
                sev = "critical"
            alerts.append({
                "type": "brute_force", "severity": sev,
                "source_ip": ips[0], "user": user, "asset": f"account:{user}",
                "title": f"Brute-force on '{user}' ({len(evs)} failed logins)",
                "description": f"{len(evs)} failed logins for '{user}' from {len(ips)} IP(s) in {WINDOW}s."
                               + (" A successful login followed — possible breach." if breached else ""),
                "evidence_ids": [e["id"] for e in evs if "id" in e],
                "recommendation": RECOMMENDATIONS["brute_force"],
            })

    # Credential stuffing: distinct users failed from one IP
    fails_by_ip = defaultdict(list)
    for e in recent:
        if e["action"] == "login" and e["status_code"] in (401, 403):
            fails_by_ip[e["source_ip"]].append(e)
    for ip, evs in fails_by_ip.items():
        users = {e["user"] for e in evs}
        if len(users) >= STUFFING_ACCOUNTS:
            sev = _severity_for(len(users), (STUFFING_ACCOUNTS, 12, 20))
            alerts.append({
                "type": "credential_stuffing", "severity": sev,
                "source_ip": ip, "user": None, "asset": "auth-service",
                "title": f"Credential stuffing from {ip} ({len(users)} accounts)",
                "description": f"{ip} attempted logins against {len(users)} distinct accounts "
                               f"({len(evs)} failures) in {WINDOW}s.",
                "evidence_ids": [e["id"] for e in evs if "id" in e],
                "recommendation": RECOMMENDATIONS["credential_stuffing"],
            })

    # Port scan: distinct endpoints from one IP
    endpoints_by_ip = defaultdict(list)
    for e in recent:
        endpoints_by_ip[e["source_ip"]].append(e)
    for ip, evs in endpoints_by_ip.items():
        endpoints = {e["endpoint"].split("?")[0] for e in evs}
        if len(endpoints) >= SCAN_ENDPOINTS:
            sev = _severity_for(len(endpoints), (SCAN_ENDPOINTS, 12, 18))
            alerts.append({
                "type": "port_scan", "severity": sev,
                "source_ip": ip, "user": None, "asset": "web-perimeter",
                "title": f"Endpoint scan from {ip} ({len(endpoints)} paths)",
                "description": f"{ip} probed {len(endpoints)} distinct endpoints in {WINDOW}s "
                               f"— consistent with reconnaissance.",
                "evidence_ids": [e["id"] for e in evs if "id" in e],
                "recommendation": RECOMMENDATIONS["port_scan"],
            })

    # SQLi probing: suspicious payloads
    sqli_by_ip = defaultdict(list)
    for e in recent:
        blob = f"{e.get('param') or ''} {e.get('endpoint') or ''}"
        if SQLI_RE.search(blob):
            sqli_by_ip[e["source_ip"]].append(e)
    for ip, evs in sqli_by_ip.items():
        sev = _severity_for(len(evs), (1, 4, 8))
        if sev == "low":
            sev = "medium"  # any injection attempt is at least medium
        alerts.append({
            "type": "sqli", "severity": sev,
            "source_ip": ip, "user": None, "asset": "app-database",
            "title": f"SQL injection probing from {ip} ({len(evs)} payloads)",
            "description": f"{ip} sent {len(evs)} requests containing SQL-injection patterns.",
            "evidence_ids": [e["id"] for e in evs if "id" in e],
            "recommendation": RECOMMENDATIONS["sqli"],
        })

    # Impossible travel: same user, 2+ countries in window
    countries_by_user = defaultdict(lambda: defaultdict(list))
    for e in recent:
        if e["action"] == "login" and e["status_code"] == 200:
            countries_by_user[e["user"]][e["country"]].append(e)
    for user, by_country in countries_by_user.items():
        if user == "-" or len(by_country) < 2:
            continue
        evs = [e for evs in by_country.values() for e in evs]
        alerts.append({
            "type": "impossible_travel", "severity": "high",
            "source_ip": evs[0]["source_ip"], "user": user, "asset": f"account:{user}",
            "title": f"Impossible travel for '{user}' ({', '.join(by_country)})",
            "description": f"'{user}' logged in from {len(by_country)} countries "
                           f"({', '.join(by_country)}) within {WINDOW}s.",
            "evidence_ids": [e["id"] for e in evs if "id" in e],
            "recommendation": RECOMMENDATIONS["impossible_travel"],
        })

    return alerts


# --- Anomaly detection (Isolation Forest) -----------------------------------
class AnomalyDetector:
    """Per-source-IP feature engineering + Isolation Forest outlier detection."""

    FEATURES = [
        "request_rate", "failed_login_rate", "distinct_endpoints",
        "distinct_users", "error_ratio", "tool_ua_ratio", "far_country_ratio",
    ]

    def __init__(self):
        self.model = None
        self.trained = False

    MIN_EVENTS = 4  # ignore IPs with too little activity to featurize meaningfully

    @staticmethod
    def _featurize(events):
        """Group events by source_ip within their window → feature vectors.

        Only IPs with enough activity are scored; sparse one-off IPs are noise.
        """
        by_ip = defaultdict(list)
        for e in events:
            by_ip[e["source_ip"]].append(e)
        rows, ips = [], []
        for ip, evs in by_ip.items():
            if len(evs) < AnomalyDetector.MIN_EVENTS:
                continue
            span = max(1.0, max(e["ts"] for e in evs) - min(e["ts"] for e in evs))
            fails = sum(1 for e in evs if e["status_code"] in (401, 403))
            errors = sum(1 for e in evs if e["status_code"] >= 400)
            tool_ua = sum(1 for e in evs if any(
                t in (e.get("user_agent") or "") for t in ("sqlmap", "Nmap", "curl", "Hydra", "requests")))
            far = sum(1 for e in evs if e["country"] in ("RU", "CN", "BR", "NG", "IR", "KP"))
            n = len(evs)
            rows.append([
                n / span,
                fails / n,
                len({e["endpoint"].split("?")[0] for e in evs}),
                len({e["user"] for e in evs}),
                errors / n,
                tool_ua / n,
                far / n,
            ])
            ips.append(ip)
        return np.array(rows, dtype=float) if rows else np.empty((0, len(AnomalyDetector.FEATURES))), ips

    def train(self, events):
        if not HAVE_SKLEARN:
            return False
        X, _ = self._featurize(events)
        if len(X) < 10:
            return False
        self.model = IsolationForest(
            n_estimators=100, contamination=0.08, random_state=42
        )
        self.model.fit(X)
        self.trained = True
        return True

    def score(self, events):
        """Returns dict: source_ip -> anomaly_score (higher = more anomalous)."""
        if not self.trained or not HAVE_SKLEARN:
            return {}
        X, ips = self._featurize(events)
        if len(X) == 0:
            return {}
        # decision_function: lower = more anomalous. Flip so higher = worse.
        raw = self.model.decision_function(X)
        preds = self.model.predict(X)  # -1 outlier, 1 inlier
        out = {}
        for ip, s, p in zip(ips, raw, preds):
            out[ip] = {"score": float(-s), "outlier": int(p) == -1}
        return out

    def anomaly_alerts(self, events):
        alerts = []
        scores = self.score(events)
        by_ip = defaultdict(list)
        for e in events:
            by_ip[e["source_ip"]].append(e)
        for ip, info in scores.items():
            if not info["outlier"]:
                continue
            evs = by_ip[ip]
            # Skip if these events are purely normal-labeled AND low volume (reduce FP noise)
            sev = "high" if info["score"] > 0.15 else "medium"
            alerts.append({
                "type": "anomaly", "severity": sev,
                "source_ip": ip, "user": None, "asset": "ml-baseline",
                "title": f"Anomalous behavior from {ip} (score {info['score']:.2f})",
                "description": f"Isolation Forest flagged {ip} as an outlier "
                               f"(score {info['score']:.2f}) across {len(evs)} events.",
                "evidence_ids": [e["id"] for e in evs if "id" in e][:20],
                "recommendation": RECOMMENDATIONS["anomaly"],
                "anomaly_score": round(info["score"], 3),
            })
        return alerts


# --- Precision / recall -----------------------------------------------------
def evaluate(alerts, events):
    """Compute precision/recall of alerts vs ground-truth labels.

    A detection is a 'true positive' if its evidence events are majority-attack.
    Recall is measured over attack_ids that produced any alert.
    """
    attack_labels = {"brute_force", "credential_stuffing", "port_scan", "sqli", "impossible_travel"}
    events_by_id = {e["id"]: e for e in events if "id" in e}

    tp = fp = 0
    detected_attack_ids = set()
    for a in alerts:
        ev = [events_by_id[i] for i in a.get("evidence_ids", []) if i in events_by_id]
        if not ev:
            continue
        attack_ev = [e for e in ev if e["label"] in attack_labels]
        if len(attack_ev) >= len(ev) / 2:
            tp += 1
            for e in attack_ev:
                if e.get("attack_id"):
                    detected_attack_ids.add(e["attack_id"])
        else:
            fp += 1

    total_attack_ids = {e["attack_id"] for e in events if e.get("attack_id")}
    missed = total_attack_ids - detected_attack_ids
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = len(detected_attack_ids) / len(total_attack_ids) if total_attack_ids else 1.0
    return {
        "true_positives": tp, "false_positives": fp,
        "precision": round(precision, 3), "recall": round(recall, 3),
        "attacks_total": len(total_attack_ids),
        "attacks_detected": len(detected_attack_ids),
        "attacks_missed": len(missed),
    }
