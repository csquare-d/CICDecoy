const MAP = {
  active: { color: "var(--green)", label: "ONLINE" },
  healthy: { color: "var(--green)", label: "HEALTHY" },
  rotating: { color: "var(--amber)", label: "ROTATING" },
  degraded: { color: "var(--amber)", label: "DEGRADED" },
  offline: { color: "var(--red)", label: "OFFLINE" },
  unhealthy: { color: "var(--red)", label: "UNHEALTHY" },
};

export default function StatusIndicator({ status }) {
  const entry = MAP[status] || MAP.active;

  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 6,
        fontSize: "var(--text-xs)",
        fontWeight: 600,
        letterSpacing: "0.06em",
        color: entry.color,
        fontFamily: "var(--mono)",
      }}
    >
      <span
        style={{
          width: 8,
          height: 8,
          borderRadius: "50%",
          backgroundColor: entry.color,
          flexShrink: 0,
        }}
      />
      {entry.label}
    </span>
  );
}
