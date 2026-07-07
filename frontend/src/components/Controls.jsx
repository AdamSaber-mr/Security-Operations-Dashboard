import { useState } from "react";
import { TYPE_LABELS } from "../format.js";

const DESCRIPTIONS = {
  brute_force: "Flood one account with failed logins",
  credential_stuffing: "One IP, many accounts",
  port_scan: "Probe many endpoints fast",
  sqli: "Inject SQL payloads",
  impossible_travel: "Same user, two countries",
};

export default function LaunchControl({ scenarios, onLaunch }) {
  const [busy, setBusy] = useState(null);

  async function fire(name) {
    setBusy(name);
    try {
      await onLaunch(name);
    } finally {
      setTimeout(() => setBusy(null), 600);
    }
  }

  return (
    <div className="panel">
      <div className="panel-head">
        <h2>⚡ Launch Attack (Demo)</h2>
      </div>
      <div className="panel-body">
        <div className="launch-grid">
          {scenarios.map((s) => (
            <button
              key={s}
              className="launch-btn"
              disabled={busy === s}
              onClick={() => fire(s)}
            >
              <div className="n">{busy === s ? "Firing…" : TYPE_LABELS[s] || s}</div>
              <div className="d">{DESCRIPTIONS[s] || ""}</div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
