import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from "recharts";
import { TYPE_COLORS, TYPE_LABELS, SEV_COLORS } from "../format.js";

const axis = { stroke: "#4b5a76", fontSize: 10 };
const tooltipStyle = {
  background: "#111725",
  border: "1px solid #1f2937",
  borderRadius: 8,
  fontSize: 12,
};

export function TimelineChart({ data }) {
  const fmt = data.map((d) => ({
    ...d,
    label: new Date(d.t * 1000).toLocaleTimeString("en-US", {
      hour12: false, minute: "2-digit", second: "2-digit",
    }),
  }));
  return (
    <div className="chart-wrap">
      <ResponsiveContainer width="100%" height={140}>
        <AreaChart data={fmt} margin={{ top: 5, right: 8, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="gN" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.5} />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="gA" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.6} />
              <stop offset="100%" stopColor="#f43f5e" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#1a2333" vertical={false} />
          <XAxis dataKey="label" {...axis} tickLine={false} />
          <YAxis {...axis} tickLine={false} width={30} />
          <Tooltip contentStyle={tooltipStyle} />
          <Area type="monotone" dataKey="normal" stroke="#38bdf8" fill="url(#gN)" strokeWidth={1.5} />
          <Area type="monotone" dataKey="attack" stroke="#f43f5e" fill="url(#gA)" strokeWidth={1.5} />
        </AreaChart>
      </ResponsiveContainer>
      <div className="chart-legend">
        <span><i style={{ background: "#38bdf8" }} />Normal</span>
        <span><i style={{ background: "#f43f5e" }} />Attack</span>
      </div>
    </div>
  );
}

export function AttackTypeChart({ data }) {
  const fmt = data.map((d) => ({ ...d, name: TYPE_LABELS[d.type] || d.type }));
  return (
    <div className="chart-wrap">
      <ResponsiveContainer width="100%" height={Math.max(120, fmt.length * 34)}>
        <BarChart data={fmt} layout="vertical" margin={{ top: 0, right: 12, left: 10, bottom: 0 }}>
          <XAxis type="number" {...axis} tickLine={false} axisLine={false} />
          <YAxis type="category" dataKey="name" {...axis} width={92} tickLine={false} axisLine={false} />
          <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#ffffff08" }} />
          <Bar dataKey="count" radius={[0, 4, 4, 0]}>
            {fmt.map((d, i) => (
              <Cell key={i} fill={TYPE_COLORS[d.type] || "#7c8aa5"} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityDonut({ data }) {
  const order = ["critical", "high", "medium", "low"];
  const fmt = order
    .map((s) => data.find((d) => d.severity === s))
    .filter(Boolean);
  const total = fmt.reduce((a, b) => a + b.count, 0);
  if (!total) return <div className="detail-empty">No active alerts</div>;
  return (
    <div className="chart-wrap" style={{ position: "relative" }}>
      <ResponsiveContainer width="100%" height={150}>
        <PieChart>
          <Pie
            data={fmt} dataKey="count" nameKey="severity"
            innerRadius={42} outerRadius={62} paddingAngle={2} stroke="none"
          >
            {fmt.map((d, i) => (
              <Cell key={i} fill={SEV_COLORS[d.severity]} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} />
        </PieChart>
      </ResponsiveContainer>
      <div style={{
        position: "absolute", top: "50%", left: "50%", transform: "translate(-50%,-60%)",
        textAlign: "center", pointerEvents: "none",
      }}>
        <div style={{ fontSize: 22, fontWeight: 700, fontFamily: "var(--font-mono)" }}>{total}</div>
        <div style={{ fontSize: 9, color: "var(--muted)", textTransform: "uppercase" }}>alerts</div>
      </div>
      <div className="chart-legend" style={{ justifyContent: "center" }}>
        {fmt.map((d) => (
          <span key={d.severity}>
            <i style={{ background: SEV_COLORS[d.severity] }} />{d.severity} ({d.count})
          </span>
        ))}
      </div>
    </div>
  );
}
