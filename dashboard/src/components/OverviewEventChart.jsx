import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "./Charts";

export default function OverviewEventChart({ timeSeries, colors }) {
  return (
    <ResponsiveContainer width="100%" height={160}>
      <AreaChart data={timeSeries} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
        <defs>
          <linearGradient id="areaFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colors["--accent"]} stopOpacity={0.25} />
            <stop offset="95%" stopColor={colors["--accent"]} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke={colors["--border"]} vertical={false} />
        <XAxis
          dataKey="time"
          tick={{ fill: colors["--text-dim"], fontSize: 10 }}
          axisLine={{ stroke: colors["--border"] }}
          tickLine={false}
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
          labelStyle={{ fontWeight: 600 }}
          formatter={(val) => [val, "Events"]}
        />
        <Area
          type="monotone"
          dataKey="count"
          stroke={colors["--accent"]}
          strokeWidth={2}
          fill="url(#areaFill)"
          isAnimationActive={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
