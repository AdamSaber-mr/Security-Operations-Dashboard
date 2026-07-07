"""Module 1 - Attack Simulator.

Generates SYNTHETIC security events against a MOCK in-memory target.
Never sends any real network traffic. Every event is labeled with ground truth.
"""
import random
import time
import uuid
from datetime import datetime, timezone

# --- Mock world -------------------------------------------------------------
USERS = ["alice", "bob", "carol", "dave", "erin", "admin", "svc_backup", "frank", "grace"]
NORMAL_ENDPOINTS = [
    "/", "/login", "/dashboard", "/profile", "/api/orders", "/api/products",
    "/settings", "/logout", "/api/reports", "/help",
]
SCAN_ENDPOINTS = [
    "/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/api/v1/users",
    "/backup.zip", "/config.php", "/.git/config", "/server-status", "/actuator/health",
    "/api/internal", "/debug", "/xmlrpc.php", "/shell", "/console",
]
COUNTRIES = ["US", "US", "US", "GB", "DE", "CA", "FR", "NL"]
# Each user has a stable "home country" so normal logins don't trip impossible-travel.
HOME_COUNTRY = {}


def _home_country(user):
    if user not in HOME_COUNTRY:
        HOME_COUNTRY[user] = random.choice(COUNTRIES)
    return HOME_COUNTRY[user]
FAR_COUNTRIES = ["RU", "CN", "BR", "NG", "IR", "KP"]
NORMAL_UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/17.0",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile Safari",
]
TOOL_UA = ["sqlmap/1.7", "Nmap Scripting Engine", "python-requests/2.31", "curl/8.4.0", "Hydra"]
SQLI_PAYLOADS = [
    "' OR '1'='1", "1; DROP TABLE users;--", "admin'--", "' UNION SELECT null,version()--",
    "1' AND SLEEP(5)--", "%27%20OR%201=1", "') OR ('a'='a",
]


def _now():
    t = time.time()
    return t, datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _rand_ip(prefix=None):
    if prefix:
        return f"{prefix}.{random.randint(1, 254)}"
    return f"{random.randint(11, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


# Stable pool of internal client workstation IPs so normal traffic recurs from the
# same hosts — this lets the anomaly baseline form and makes attack IPs stand out.
CLIENT_IPS = [f"10.0.{random.randint(0, 4)}.{random.randint(1, 254)}" for _ in range(25)]


def make_normal_event():
    ts, timestamp = _now()
    action = random.choices(["login", "request"], weights=[0.2, 0.8])[0]
    if action == "login":
        status = random.choices([200, 401], weights=[0.9, 0.1])[0]
        endpoint = "/login"
    else:
        status = random.choices([200, 200, 200, 404, 500], weights=[0.7, 0.1, 0.1, 0.07, 0.03])[0]
        endpoint = random.choice(NORMAL_ENDPOINTS)
    user = random.choice(USERS)
    return {
        "ts": ts, "timestamp": timestamp,
        "source_ip": random.choice(CLIENT_IPS),
        "user": user, "action": action, "endpoint": endpoint,
        "status_code": status, "country": _home_country(user),
        "user_agent": random.choice(NORMAL_UA), "param": None,
        "label": "normal", "attack_id": None,
    }


# --- Attack scenarios -------------------------------------------------------
def scenario_brute_force(intensity=1.0):
    """Many failed logins on ONE account from one/few IPs."""
    attack_id = str(uuid.uuid4())[:8]
    target = random.choice(["admin", "alice", "svc_backup"])
    n = int(random.randint(25, 60) * intensity)
    ips = [_rand_ip() for _ in range(random.randint(1, 3))]
    events = []
    for i in range(n):
        ts, timestamp = _now()
        success = i == n - 1 and random.random() < 0.15  # occasional breach at the end
        events.append({
            "ts": ts, "timestamp": timestamp, "source_ip": random.choice(ips),
            "user": target, "action": "login", "endpoint": "/login",
            "status_code": 200 if success else 401,
            "country": random.choice(FAR_COUNTRIES),
            "user_agent": random.choice(TOOL_UA), "param": None,
            "label": "brute_force", "attack_id": attack_id,
        })
    return attack_id, "brute_force", events


def scenario_credential_stuffing(intensity=1.0):
    """Failed logins across MANY accounts from ONE IP."""
    attack_id = str(uuid.uuid4())[:8]
    ip = _rand_ip()
    n = int(random.randint(20, 45) * intensity)
    events = []
    for _ in range(n):
        ts, timestamp = _now()
        events.append({
            "ts": ts, "timestamp": timestamp, "source_ip": ip,
            "user": random.choice(USERS + ["user%d" % random.randint(1, 999)]),
            "action": "login", "endpoint": "/login",
            "status_code": random.choices([401, 403, 200], weights=[0.85, 0.1, 0.05])[0],
            "country": random.choice(FAR_COUNTRIES),
            "user_agent": random.choice(TOOL_UA), "param": None,
            "label": "credential_stuffing", "attack_id": attack_id,
        })
    return attack_id, "credential_stuffing", events


def scenario_port_scan(intensity=1.0):
    """One IP hitting many distinct endpoints rapidly."""
    attack_id = str(uuid.uuid4())[:8]
    ip = _rand_ip()
    endpoints = random.sample(SCAN_ENDPOINTS, k=min(len(SCAN_ENDPOINTS), int(10 * intensity) + 4))
    events = []
    for ep in endpoints:
        ts, timestamp = _now()
        events.append({
            "ts": ts, "timestamp": timestamp, "source_ip": ip,
            "user": "-", "action": "request", "endpoint": ep,
            "status_code": random.choice([404, 404, 403, 200, 401, 500]),
            "country": random.choice(FAR_COUNTRIES),
            "user_agent": random.choice(TOOL_UA), "param": None,
            "label": "port_scan", "attack_id": attack_id,
        })
    return attack_id, "port_scan", events


def scenario_sqli(intensity=1.0):
    """Requests containing suspicious payloads in parameters."""
    attack_id = str(uuid.uuid4())[:8]
    ip = _rand_ip()
    n = int(random.randint(6, 15) * intensity)
    events = []
    for _ in range(n):
        ts, timestamp = _now()
        payload = random.choice(SQLI_PAYLOADS)
        endpoint = random.choice(["/api/products", "/login", "/api/orders", "/search"])
        events.append({
            "ts": ts, "timestamp": timestamp, "source_ip": ip,
            "user": random.choice(USERS + ["-"]), "action": "request",
            "endpoint": f"{endpoint}?id={payload}",
            "status_code": random.choice([500, 500, 200, 403]),
            "country": random.choice(FAR_COUNTRIES),
            "user_agent": random.choice(TOOL_UA), "param": payload,
            "label": "sqli", "attack_id": attack_id,
        })
    return attack_id, "sqli", events


def scenario_impossible_travel(intensity=1.0):
    """Same user logging in from far-apart countries minutes apart."""
    attack_id = str(uuid.uuid4())[:8]
    user = random.choice(USERS)
    events = []
    ts, timestamp = _now()
    events.append({
        "ts": ts, "timestamp": timestamp, "source_ip": _rand_ip("10.0.1"),
        "user": user, "action": "login", "endpoint": "/login",
        "status_code": 200, "country": "US",
        "user_agent": random.choice(NORMAL_UA), "param": None,
        "label": "impossible_travel", "attack_id": attack_id,
    })
    ts, timestamp = _now()
    events.append({
        "ts": ts, "timestamp": timestamp, "source_ip": _rand_ip(),
        "user": user, "action": "login", "endpoint": "/login",
        "status_code": 200, "country": random.choice(FAR_COUNTRIES),
        "user_agent": random.choice(NORMAL_UA), "param": None,
        "label": "impossible_travel", "attack_id": attack_id,
    })
    return attack_id, "impossible_travel", events


SCENARIOS = {
    "brute_force": scenario_brute_force,
    "credential_stuffing": scenario_credential_stuffing,
    "port_scan": scenario_port_scan,
    "sqli": scenario_sqli,
    "impossible_travel": scenario_impossible_travel,
}


def launch_scenario(name, intensity=1.0):
    if name not in SCENARIOS:
        raise ValueError(f"unknown scenario: {name}")
    return SCENARIOS[name](intensity)
