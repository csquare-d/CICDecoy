import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "./Charts";

export default function IntelligenceGeoChart({ topCountries, colors }) {
  return (
    <ResponsiveContainer width="100%" height={Math.max(topCountries.length * 32, 120)}>
      <BarChart
        data={topCountries}
        layout="vertical"
        margin={{ top: 0, right: 16, left: 4, bottom: 0 }}
      >
        <CartesianGrid strokeDasharray="3 3" stroke={colors["--border"]} horizontal={false} />
        <XAxis
          type="number"
          allowDecimals={false}
          tick={{ fill: colors["--text-dim"], fontSize: 10 }}
          axisLine={{ stroke: colors["--border"] }}
          tickLine={false}
        />
        <YAxis
          type="category"
          dataKey="name"
          tick={{ fill: colors["--text-dim"], fontSize: 10 }}
          axisLine={false}
          tickLine={false}
          width={80}
        />
        <Tooltip
          contentStyle={{
            background: colors["--bg-panel"],
            border: `1px solid ${colors["--border"]}`,
            borderRadius: 4,
            fontSize: 11,
            color: colors["--text-dim"],
          }}
          formatter={(val) => [val, "Sessions"]}
        />
        <Bar
          dataKey="sessions"
          fill={colors["--accent"]}
          radius={[0, 2, 2, 0]}
          isAnimationActive={false}
        />
      </BarChart>
    </ResponsiveContainer>
  );
}
