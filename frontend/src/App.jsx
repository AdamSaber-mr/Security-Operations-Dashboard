import { useEffect, useState, useCallback, useRef } from "react";
import { api } from "./api.js";
import EventFeed from "./components/EventFeed.jsx";
import Alerts from "./components/Alerts.jsx";
import IncidentDetail from "./components/IncidentDetail.jsx";
import LaunchControl from "./components/Controls.jsx";
import Summary from "./components/Summary.jsx";
import { TimelineChart, AttackTypeChart, SeverityDonut } from "./components/Charts.jsx";

const POLL_MS = 2000;

export default function App() {
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [summary, setSummary] = useState(null);
  const [scenarios, setScenarios] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [running, setRunning] = useState(true);
  const [connected, setConnected] = useState(false);
  const summaryTick = useRef(0);

  const poll = useCallback(async () => {
    try {
      const [ev, al, an, me] = await Promise.all([
        api.events(60),
        api.alerts(100),
        api.analytics(600),
        api.metrics(),
      ]);
      setEvents(ev);
      setAlerts(al);
      setAnalytics(an);
      setMetrics(me);
      setConnected(true);
      // refresh summary every ~5th poll (~10s)
      summaryTick.current = (summaryTick.current + 1) % 5;
      if (summaryTick.current === 0) {
        api.summary(3600).then(setSummary).catch(() => {});
      }
    } catch (e) {
      setConnected(false);
    }
  }, []);

  useEffect(() => {
    api.scenarios().then(setScenarios).catch(() => {});
    api.summary(3600).then(setSummary).catch(() => {});
    api.config().then((c) => setRunning(c.running)).catch(() => {});
    poll();
    const id = setInterval(poll, POLL_MS);
    return () => clearInterval(id);
  }, [poll]);

  // load detail for the selected alert
  useEffect(() => {
    if (selectedId == null) { setSelectedAlert(null); return; }
    api.alert(selectedId).then(setSelectedAlert).catch(() => setSelectedAlert(null));
  }, [selectedId, alerts]);

  async function handleAction(id, status) {
    await api.setStatus(id, status);
    poll();
    if (id === selectedId) api.alert(id).then(setSelectedAlert).catch(() => {});
  }

  async function handleLaunch(name) {
    await api.launch(name, 1.4);
    poll();
  }

  async function togglePause() {
    const next = !running;
    setRunning(next);
    await api.setConfig({ running: next });
  }

  const totals = analytics?.totals || {};

  return (
    <div className="app">
      <header className="header">
        <div className="logo">
          <div className="mark">S</div>
          <div>
            <h1>SENTINEL SOC</h1>
            <div className="sub">Security Operations Center · synthetic threat detection</div>
          </div>
        </div>
        <div className="header-stats">
          <div className="hstat">
            <div className="v">{totals.events ?? "—"}</div>
            <div className="l">Events / 10m</div>
          </div>
          <div className="hstat">
            <div className="v" style={{ color: "var(--critical)" }}>{totals.attack_events ?? "—"}</div>
            <div className="l">Attack Events</div>
          </div>
          <div className="hstat">
            <div className="v" style={{ color: "var(--high)" }}>{totals.active_alerts ?? "—"}</div>
            <div className="l">Active Alerts</div>
          </div>
          <button className="btn pause" onClick={togglePause}>
            {running ? "⏸ Pause" : "▶ Resume"}
          </button>
          <div className={`live-dot ${running && connected ? "" : "paused"}`}>
            <span className="dot" />
            {connected ? (running ? "LIVE" : "PAUSED") : "OFFLINE"}
          </div>
        </div>
      </header>

      <div className="grid">
        {/* Column 1 — event feed + launcher */}
        <div className="col">
          <EventFeed events={events} />
          <LaunchControl scenarios={scenarios} onLaunch={handleLaunch} />
        </div>

        {/* Column 2 — alerts + incident detail */}
        <div className="col">
          <Alerts alerts={alerts} selectedId={selectedId} onSelect={setSelectedId} />
          <IncidentDetail alert={selectedAlert} onAction={handleAction} />
        </div>

        {/* Column 3 — analytics + summary */}
        <div className="col">
          <div className="panel">
            <div className="panel-head"><h2>Detection Performance</h2></div>
            <div className="panel-body">
              <div className="metrics-row">
                <div className={`metric-tile ${metrics && metrics.precision >= 0.7 ? "good" : "warn"}`}>
                  <div className="v">{metrics ? `${Math.round(metrics.precision * 100)}%` : "—"}</div>
                  <div className="l">Precision</div>
                </div>
                <div className={`metric-tile ${metrics && metrics.recall >= 0.7 ? "good" : "warn"}`}>
                  <div className="v">{metrics ? `${Math.round(metrics.recall * 100)}%` : "—"}</div>
                  <div className="l">Recall</div>
                </div>
                <div className="metric-tile">
                  <div className="v">{metrics ? metrics.false_positives : "—"}</div>
                  <div className="l">False Pos</div>
                </div>
              </div>
              <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 8, lineHeight: 1.4 }}>
                {metrics
                  ? `${metrics.attacks_detected}/${metrics.attacks_total} attack campaigns detected. Lower precision = more alert fatigue.`
                  : "Measuring against ground-truth labels…"}
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-head"><h2>Attacks Over Time</h2></div>
            {analytics ? <TimelineChart data={analytics.timeline} /> : <div className="detail-empty">…</div>}
          </div>

          <div className="panel">
            <div className="panel-head"><h2>Attack Types</h2></div>
            {analytics && analytics.attack_types.length > 0
              ? <AttackTypeChart data={analytics.attack_types} />
              : <div className="detail-empty">No attacks in window</div>}
          </div>

          <div className="panel">
            <div className="panel-head"><h2>Alerts by Severity</h2></div>
            {analytics ? <SeverityDonut data={analytics.severity} /> : <div className="detail-empty">…</div>}
          </div>

          <Summary summary={summary} onRefresh={() => api.summary(3600).then(setSummary)} />
        </div>
      </div>
    </div>
  );
}
