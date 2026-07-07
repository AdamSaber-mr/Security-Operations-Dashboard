import { clockTime, scClass, TYPE_LABELS } from "../format.js";

export default function EventFeed({ events }) {
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Live Event Feed</h2>
        <span className="count">{events.length}</span>
      </div>
      <div className="feed scrollbar">
        {events.length === 0 && <div className="detail-empty">Waiting for events…</div>}
        {events.map((e) => {
          const attack = e.label !== "normal";
          return (
            <div key={e.id} className={`feed-row ${attack ? "attack" : ""}`}>
              <span className="time">{clockTime(e.timestamp)}</span>
              <span className="desc">
                <span className="ip">{e.source_ip}</span>{" "}
                {e.user && e.user !== "-" ? `${e.user} ` : ""}
                {e.action} {e.endpoint}
              </span>
              <span style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <span className={`status-code ${scClass(e.status_code)}`}>{e.status_code}</span>
                <span className={`badge ${attack ? "attack" : "normal"}`}>
                  {attack ? (TYPE_LABELS[e.label] || e.label) : "normal"}
                </span>
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
