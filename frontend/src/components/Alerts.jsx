import { clockTime, TYPE_LABELS } from "../format.js";

export default function Alerts({ alerts, selectedId, onSelect }) {
  const active = alerts.filter((a) => a.status === "active").length;
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Active Alerts</h2>
        <span className="count">{active} active</span>
      </div>
      <div className="alerts scrollbar">
        {alerts.length === 0 && <div className="detail-empty">No alerts yet.</div>}
        {alerts.map((a) => (
          <div
            key={a.id}
            className={`alert-card sev-${a.severity} ${a.status} ${
              selectedId === a.id ? "sel" : ""
            }`}
            onClick={() => onSelect(a.id)}
          >
            <div className="alert-top">
              <span className={`sev-pill ${a.severity}`}>{a.severity}</span>
              <span className="alert-title">{a.title}</span>
              {a.status !== "active" && (
                <span className="status-tag">{a.status.replace("_", " ")}</span>
              )}
            </div>
            <div className="alert-meta">
              {clockTime(a.timestamp)} · {TYPE_LABELS[a.type] || a.type}
              {a.asset ? ` · ${a.asset}` : ""}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
