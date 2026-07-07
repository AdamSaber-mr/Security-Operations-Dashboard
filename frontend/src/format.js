export function shortTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString("en-US", { hour12: false });
}

export function clockTime(iso) {
  // iso like 2026-07-07T12:36:38
  return iso ? iso.split("T")[1] : "";
}

export const SEV_COLORS = {
  low: "#38bdf8",
  medium: "#fbbf24",
  high: "#fb923c",
  critical: "#f43f5e",
};

export const TYPE_COLORS = {
  brute_force: "#f43f5e",
  credential_stuffing: "#fb923c",
  port_scan: "#a78bfa",
  sqli: "#22d3ee",
  impossible_travel: "#fbbf24",
  anomaly: "#34d399",
};

export const TYPE_LABELS = {
  brute_force: "Brute Force",
  credential_stuffing: "Cred Stuffing",
  port_scan: "Port Scan",
  sqli: "SQL Injection",
  impossible_travel: "Impossible Travel",
  anomaly: "ML Anomaly",
};

export function scClass(code) {
  if (code >= 500) return "sc-5";
  if (code >= 400) return "sc-4";
  return "sc-2";
}
