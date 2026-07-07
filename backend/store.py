"""SQLite-backed event/alert store. Thread-safe via one connection per call."""
import json
import os
import sqlite3
import threading
import time

DB_PATH = os.environ.get("SENTINEL_DB", os.path.join(os.path.dirname(__file__), "sentinel.db"))

_write_lock = threading.Lock()


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db(fresh=False):
    if fresh and os.path.exists(DB_PATH):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(DB_PATH + suffix)
            except FileNotFoundError:
                pass
    conn = _connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            timestamp TEXT NOT NULL,
            source_ip TEXT, user TEXT, action TEXT, endpoint TEXT,
            status_code INTEGER, country TEXT, user_agent TEXT,
            param TEXT, label TEXT, attack_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS idx_events_attack ON events(attack_id);

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            timestamp TEXT NOT NULL,
            type TEXT, severity TEXT, source_ip TEXT, user TEXT,
            asset TEXT, title TEXT, description TEXT,
            recommendation TEXT,
            evidence_ids TEXT, status TEXT DEFAULT 'active',
            anomaly_score REAL, attack_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

        CREATE TABLE IF NOT EXISTS attacks (
            attack_id TEXT PRIMARY KEY,
            ts REAL NOT NULL,
            scenario TEXT,
            event_count INTEGER
        );
        """
    )
    conn.commit()
    conn.close()


def insert_events(events):
    """events: list of dicts. Returns list of inserted row ids."""
    with _write_lock:
        conn = _connect()
        cur = conn.cursor()
        ids = []
        for e in events:
            cur.execute(
                """INSERT INTO events
                   (ts, timestamp, source_ip, user, action, endpoint, status_code,
                    country, user_agent, param, label, attack_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    e["ts"], e["timestamp"], e["source_ip"], e["user"], e["action"],
                    e["endpoint"], e["status_code"], e["country"], e["user_agent"],
                    e.get("param"), e["label"], e.get("attack_id"),
                ),
            )
            ids.append(cur.lastrowid)
        conn.commit()
        conn.close()
        return ids


def register_attack(attack_id, scenario, event_count):
    with _write_lock:
        conn = _connect()
        conn.execute(
            "INSERT OR REPLACE INTO attacks (attack_id, ts, scenario, event_count) VALUES (?,?,?,?)",
            (attack_id, time.time(), scenario, event_count),
        )
        conn.commit()
        conn.close()


def insert_alert(alert):
    with _write_lock:
        conn = _connect()
        cur = conn.execute(
            """INSERT INTO alerts
               (ts, timestamp, type, severity, source_ip, user, asset, title,
                description, recommendation, evidence_ids, status, anomaly_score, attack_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                alert["ts"], alert["timestamp"], alert["type"], alert["severity"],
                alert.get("source_ip"), alert.get("user"), alert.get("asset"),
                alert["title"], alert.get("description"), alert.get("recommendation"),
                json.dumps(alert.get("evidence_ids", [])), alert.get("status", "active"),
                alert.get("anomaly_score"), alert.get("attack_id"),
            ),
        )
        conn.commit()
        alert_id = cur.lastrowid
        conn.close()
        return alert_id


def update_alert_status(alert_id, status):
    with _write_lock:
        conn = _connect()
        cur = conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        conn.commit()
        changed = cur.rowcount
        conn.close()
        return changed > 0


def get_events(since_id=0, limit=200, since_ts=None):
    conn = _connect()
    if since_ts is not None:
        rows = conn.execute(
            "SELECT * FROM events WHERE ts >= ? ORDER BY id DESC LIMIT ?",
            (since_ts, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM events WHERE id > ? ORDER BY id DESC LIMIT ?",
            (since_id, limit),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_alerts(since_id=0, limit=200, status=None):
    conn = _connect()
    q = "SELECT * FROM alerts WHERE id > ?"
    params = [since_id]
    if status:
        q += " AND status = ?"
        params.append(status)
    q += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["evidence_ids"] = json.loads(d["evidence_ids"] or "[]")
        out.append(d)
    return out


def get_alert(alert_id):
    conn = _connect()
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row:
        conn.close()
        return None
    d = dict(row)
    d["evidence_ids"] = json.loads(d["evidence_ids"] or "[]")
    evidence = conn.execute(
        f"SELECT * FROM events WHERE id IN ({','.join('?' * len(d['evidence_ids']))}) ORDER BY ts"
        if d["evidence_ids"] else "SELECT * FROM events WHERE 0",
        d["evidence_ids"],
    ).fetchall()
    d["evidence"] = [dict(e) for e in evidence]
    conn.close()
    return d


def query(sql, params=()):
    conn = _connect()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]
