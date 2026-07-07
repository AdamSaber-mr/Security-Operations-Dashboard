const base = "";

async function j(url, opts) {
  const r = await fetch(base + url, opts);
  if (!r.ok) throw new Error(`${url} → ${r.status}`);
  return r.json();
}

export const api = {
  health: () => j("/api/health"),
  events: (limit = 60) => j(`/api/events?limit=${limit}`),
  alerts: (limit = 100) => j(`/api/alerts?limit=${limit}`),
  alert: (id) => j(`/api/alerts/${id}`),
  setStatus: (id, status) =>
    j(`/api/alerts/${id}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    }),
  metrics: () => j("/api/metrics"),
  analytics: (window = 600) => j(`/api/analytics?window=${window}`),
  scenarios: () => j("/api/scenarios"),
  launch: (scenario, intensity = 1.0) =>
    j("/api/launch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario, intensity }),
    }),
  summary: (window = 3600) => j(`/api/summary?window=${window}`),
  config: () => j("/api/config"),
  setConfig: (cfg) =>
    j("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cfg),
    }),
};
