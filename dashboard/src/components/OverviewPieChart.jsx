import { PieChart, Pie, Cell, Tooltip, Legend, ResponsiveContainer } from "./Charts";

const TACTIC_COLORS = [
  "#2563eb",
  "#7c3aed",
  "#db2777",
  "#ea580c",
  "#d97706",
  "#16a34a",
  "#0891b2",
  "#4f46e5",
  "#be123c",
  "#15803d",
  "#6366f1",
  "#e11d48",
];

export default function OverviewPieChart({ tacticData, colors }) {
  return (
    <ResponsiveContainer width="100%" height={240}>
      <PieChart>
        <Pie
          data={tacticData}
          dataKey="value"
          nameKey="name"
          cx="50%"
          cy="50%"
          outerRadius={80}
          innerRadius={40}
          paddingAngle={2}
          isAnimationActive={false}
        >
          {tacticData.map((_, i) => (
            <Cell key={i} fill={TACTIC_COLORS[i % TACTIC_COLORS.length]} />
          ))}
        </Pie>
        <Tooltip
          contentStyle={{
            background: colors["--bg-panel"],
            border: `1px solid ${colors["--border"]}`,
            borderRadius: 4,
            fontSize: 11,
            color: colors["--text-dim"],
          }}
          formatter={(val, name) => [val, name]}
        />
        <Legend
          wrapperStyle={{ fontSize: 10, color: colors["--text-dim"] }}
          iconType="circle"
          iconSize={8}
        />
      </PieChart>
    </ResponsiveContainer>
  );
}
