import { clockTime, scClass, TYPE_LABELS } from "../format.js";

export default function IncidentDetail({ alert, onAction }) {
  if (!alert) {
    return (
      <div className="panel">
        <div className="panel-head"><h2>Incident Detail</h2></div>
        <div className="detail-empty">Select an alert to view the incident timeline, source, and recommended action.</div>
      </div>
    );
  }
  const ev = alert.evidence || [];
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Incident Detail</h2>
        <span className={`sev-pill ${alert.severity}`} style={{ marginLeft: "auto" }}>
          {alert.severity}
        </span>
      </div>
      <div className="panel-body detail scrollbar" style={{ maxHeight: 520, overflowY: "auto" }}>
        <h3>{alert.title}</h3>
        <div className="desc">{alert.description}</div>

        <div className="detail-grid">
          <div className="kv"><div className="k">Type</div><div className="v">{TYPE_LABELS[alert.type] || alert.type}</div></div>
          <div className="kv"><div className="k">Status</div><div className="v">{alert.status.replace("_", " ")}</div></div>
          <div className="kv"><div className="k">Source IP</div><div className="v">{alert.source_ip || "—"}</div></div>
          <div className="kv"><div className="k">Affected Asset</div><div className="v">{alert.asset || "—"}</div></div>
          {alert.user && <div className="kv"><div className="k">User</div><div className="v">{alert.user}</div></div>}
          {alert.anomaly_score != null && (
            <div className="kv"><div className="k">ML Score</div><div className="v">{alert.anomaly_score}</div></div>
          )}
        </div>

        {alert.recommendation && (
          <div className="rec-box">
            <div className="k">Recommended Action</div>
            <div className="v">{alert.recommendation}</div>
          </div>
        )}

        <div className="k" style={{ fontSize: 10, color: "var(--muted)", textTransform: "uppercase", marginBottom: 8 }}>
          Triggering Events ({ev.length})
        </div>
        <div className="timeline scrollbar">
          {ev.slice(0, 40).map((e) => (
            <div key={e.id} className="tl-item">
              <span className="t">{clockTime(e.timestamp)}</span>{" "}
              <span className="ip" style={{ color: "var(--accent)" }}>{e.source_ip}</span>{" "}
              {e.user && e.user !== "-" ? `${e.user} ` : ""}
              {e.action} {e.endpoint}{" "}
              <span className={scClass(e.status_code)}>{e.status_code}</span>
            </div>
          ))}
          {ev.length === 0 && <div className="tl-item">No evidence events linked.</div>}
        </div>

        <div className="actions">
          <button className="btn ack" onClick={() => onAction(alert.id, "acknowledged")}>Acknowledge</button>
          <button className="btn resolve" onClick={() => onAction(alert.id, "resolved")}>Resolve</button>
          <button className="btn fp" onClick={() => onAction(alert.id, "false_positive")}>False Positive</button>
        </div>
      </div>
    </div>
  );
}
