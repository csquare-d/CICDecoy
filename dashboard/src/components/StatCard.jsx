import { useMemo } from "react";
import { LineChart, Line, ResponsiveContainer } from "recharts";
import useCSSVars from "../hooks/useCSSVar";

const s = {
  card: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    padding: "16px 20px",
    textAlign: "left",
    minHeight: 80,
    display: "flex",
    flexDirection: "column",
    justifyContent: "center",
  },
  value: {
    fontSize: 24,
    fontWeight: 500,
    fontFamily: "var(--mono)",
    color: "var(--text-bright)",
    lineHeight: 1.2,
    letterSpacing: "-0.02em",
    fontVariantNumeric: "tabular-nums",
  },
  label: {
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.05em",
    color: "var(--text-muted)",
    marginBottom: 4,
    textTransform: "uppercase",
  },
  sub: { fontSize: 11, color: "var(--text-dim)", marginTop: 2 },
  sparkWrap: { marginTop: 6 },
};

function trendDirection(data) {
  if (!data || data.length < 2) return "flat";
  const half = Math.floor(data.length / 2);
  const first = data.slice(0, half).reduce((a, b) => a + b, 0) / half;
  const second = data.slice(half).reduce((a, b) => a + b, 0) / (data.length - half);
  if (second > first * 1.05) return "up";
  if (second < first * 0.95) return "down";
  return "flat";
}

export default function StatCard({ label, value, sub, trend }) {
  const colors = useCSSVars(["--green", "--red", "--text-dim"]);

  const sparkData = useMemo(() => {
    if (!trend || trend.length < 2) return null;
    return trend.map((v, i) => ({ i, v }));
  }, [trend]);

  const sparkColor = useMemo(() => {
    if (!trend) return colors["--text-dim"];
    const dir = trendDirection(trend);
    if (dir === "up") return colors["--green"];
    if (dir === "down") return colors["--red"];
    return colors["--text-dim"];
  }, [trend, colors]);

  return (
    <div style={s.card}>
      <div style={s.label}>{label}</div>
      <div style={s.value}>{value ?? "--"}</div>
      {sub && <div style={s.sub}>{sub}</div>}
      {sparkData && (
        <div style={s.sparkWrap}>
          <ResponsiveContainer width="100%" height={40}>
            <LineChart data={sparkData}>
              <Line
                type="monotone"
                dataKey="v"
                stroke={sparkColor}
                strokeWidth={1.5}
                dot={false}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
