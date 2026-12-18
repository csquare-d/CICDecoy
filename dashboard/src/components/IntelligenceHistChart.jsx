import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  LabelList,
} from "./Charts";

export default function IntelligenceHistChart({ histChartData, colors }) {
  return (
    <ResponsiveContainer width="100%" height={200}>
      <BarChart data={histChartData} margin={{ top: 16, right: 8, left: 0, bottom: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke={colors["--border"]} vertical={false} />
        <XAxis
          dataKey="label"
          tick={{ fill: colors["--text-dim"], fontSize: 9 }}
          axisLine={{ stroke: colors["--border"] }}
          tickLine={false}
          interval={0}
          angle={-30}
          textAnchor="end"
          height={40}
        />
        <YAxis
          allowDecimals={false}
          tick={{ fill: colors["--text-dim"], fontSize: 10 }}
          axisLine={false}
          tickLine={false}
          width={36}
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
          dataKey="count"
          fill={colors["--accent"]}
          radius={[3, 3, 0, 0]}
          isAnimationActive={false}
        >
          <LabelList
            dataKey="count"
            position="top"
            style={{
              fill: colors["--text-muted"] || colors["--text-dim"],
              fontSize: 9,
              fontFamily: "var(--mono)",
              fontWeight: 500,
            }}
          />
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
