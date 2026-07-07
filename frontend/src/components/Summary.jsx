export default function Summary({ summary, onRefresh }) {
  if (!summary) return null;
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>🧠 AI Incident Summary</h2>
        <button className="btn" style={{ marginLeft: "auto", padding: "3px 10px" }} onClick={onRefresh}>
          Refresh
        </button>
      </div>
      <div className="panel-body summary-box">
        <div className="headline">
          <span className={`sev-pill ${summary.severity === "none" ? "low" : summary.severity}`}>
            {summary.severity}
          </span>
          {summary.headline}
        </div>
        <div className="body">{summary.summary}</div>
        {summary.bullets?.length > 0 && (
          <ul>
            {summary.bullets.map((b, i) => <li key={i}>{b}</li>)}
          </ul>
        )}
        {summary.recommendations?.length > 0 && (
          <div className="recs">
            <div className="k">Recommendations</div>
            <ul>
              {summary.recommendations.map((r, i) => <li key={i}>{r}</li>)}
            </ul>
          </div>
        )}
        <div style={{ fontSize: 10, color: "var(--muted)", marginTop: 6 }}>
          Generated {summary.generated_at} · {summary.source}
        </div>
      </div>
    </div>
  );
}
