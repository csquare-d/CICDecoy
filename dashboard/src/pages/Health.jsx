/**
 * Health page — operational health of all platform components.
 *
 * Sections:
 *   1. Component Health cards (NATS, Database, Pipeline)
 *   2. Decoy Status table
 *   3. Alerts Summary (severity breakdown, last hour)
 *
 * Props:
 *   health — from /api/health/sensors (polled at 15s)
 */

const STATUS_COLOR = {
  healthy: "var(--green)",
  degraded: "var(--amber)",
  unhealthy: "var(--red)",
};

const STATUS_BG = {
  healthy: "var(--green-dim)",
  degraded: "var(--amber-dim)",
  unhealthy: "var(--red-dim)",
};

const s = {
  page: { animation: "fadeIn 0.3s ease" },
  sectionTitle: {
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.05em",
    color: "var(--text-muted)",
    textTransform: "uppercase",
    marginBottom: 12,
  },
  cardsRow: {
    display: "grid",
    gridTemplateColumns: "repeat(3, 1fr)",
    gap: 12,
    marginBottom: 20,
  },
  card: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    padding: "16px 18px",
  },
  cardHeader: {
    display: "flex",
    alignItems: "center",
    gap: 10,
    marginBottom: 8,
  },
  statusDot: (status) => ({
    width: 8,
    height: 8,
    borderRadius: "50%",
    backgroundColor: STATUS_COLOR[status] || "var(--text-muted)",
    flexShrink: 0,
  }),
  cardName: {
    fontSize: 13,
    fontWeight: 600,
    color: "var(--text-bright)",
    fontFamily: "var(--sans)",
  },
  cardDesc: {
    fontSize: 11,
    color: "var(--text-dim)",
    marginBottom: 6,
    fontFamily: "var(--mono)",
  },
  cardMetric: {
    fontSize: 20,
    fontWeight: 500,
    fontFamily: "var(--mono)",
    fontVariantNumeric: "tabular-nums",
    color: "var(--text-bright)",
    lineHeight: 1,
  },
  cardMetricLabel: {
    fontSize: 10,
    color: "var(--text-muted)",
    textTransform: "uppercase",
    letterSpacing: "0.05em",
    marginTop: 4,
  },
  panel: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    padding: 16,
    marginBottom: 20,
  },
  panelBody: { maxHeight: 420, overflowY: "auto" },
  table: { width: "100%", borderCollapse: "collapse", fontSize: 12 },
  th: {
    fontSize: 10,
    fontWeight: 600,
    textTransform: "uppercase",
    letterSpacing: "0.05em",
    color: "var(--text-muted)",
    textAlign: "left",
    padding: "8px 12px",
    borderBottom: "1px solid var(--border)",
    position: "sticky",
    top: 0,
    background: "var(--bg-panel)",
    zIndex: 1,
  },
  td: {
    padding: "8px 12px",
    borderBottom: "1px solid rgba(28,28,30,0.3)",
    verticalAlign: "middle",
    fontSize: 11,
  },
  mono: { fontFamily: "var(--mono)", fontSize: 11 },
  statusBadge: (status) => ({
    display: "inline-block",
    fontFamily: "var(--mono)",
    fontSize: 9,
    fontWeight: 600,
    padding: "2px 8px",
    borderRadius: 10,
    textTransform: "uppercase",
    letterSpacing: "0.3px",
    whiteSpace: "nowrap",
    background: STATUS_BG[status] || "rgba(110,118,129,0.08)",
    color: STATUS_COLOR[status] || "var(--text-dim)",
  }),
  alertsGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(5, 1fr)",
    gap: 10,
  },
  alertCard: (bg, _fg) => ({
    background: bg,
    borderRadius: 6,
    padding: "8px 16px",
    textAlign: "center",
  }),
  alertCount: (fg) => ({
    fontSize: 20,
    fontWeight: 500,
    fontFamily: "var(--mono)",
    fontVariantNumeric: "tabular-nums",
    color: fg,
    lineHeight: 1,
  }),
  alertLabel: {
    fontSize: 10,
    fontWeight: 500,
    textTransform: "uppercase",
    letterSpacing: "0.5px",
    color: "var(--text-dim)",
    marginTop: 4,
    fontFamily: "var(--mono)",
  },
  empty: {
    padding: "36px 20px",
    textAlign: "center",
    color: "var(--text-muted)",
    fontSize: 11,
    fontFamily: "var(--mono)",
  },
};

const ALERT_LEVELS = [
  { key: "critical", label: "Critical", bg: "var(--red-dim)", fg: "var(--red)" },
  { key: "high", label: "High", bg: "var(--orange-dim)", fg: "var(--orange)" },
  { key: "medium", label: "Medium", bg: "var(--amber-dim)", fg: "var(--amber)" },
  { key: "low", label: "Low", bg: "var(--green-dim)", fg: "var(--green)" },
  { key: "info", label: "Info", bg: "rgba(110,118,129,0.08)", fg: "var(--text-dim)" },
];

function ComponentCard({ name, status, description, metricValue, metricLabel }) {
  return (
    <div style={s.card}>
      <div style={s.cardHeader}>
        <span style={s.statusDot(status)} />
        <span style={s.cardName}>{name}</span>
      </div>
      <div style={s.cardDesc}>{description}</div>
      <div style={s.cardMetric}>{metricValue ?? "--"}</div>
      <div style={s.cardMetricLabel}>{metricLabel}</div>
    </div>
  );
}

function formatRelativeTime(ts) {
  if (!ts) return "--";
  try {
    const now = Date.now();
    const d = new Date(ts).getTime();
    const diffSec = Math.round((now - d) / 1000);
    if (diffSec < 0) return "just now";
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) return `${diffHr}h ago`;
    const diffDay = Math.floor(diffHr / 24);
    return `${diffDay}d ago`;
  } catch {
    return "--";
  }
}

const DECOY_STATUS_COLOR = {
  active: "var(--green)",
  healthy: "var(--green)",
  stale: "var(--amber)",
  degraded: "var(--amber)",
  offline: "var(--red)",
  unhealthy: "var(--red)",
};

export default function Health({ health }) {
  const components = health?.components || {};
  const decoys = health?.decoys || [];
  const alerts = health?.alerts || {};

  const nats = components.nats || {};
  const db = components.database || {};
  const pipeline = components.pipeline || {};

  return (
    <div style={s.page}>
      {/* Component Health */}
      <div style={s.sectionTitle}>Component Health</div>
      <div style={s.cardsRow}>
        <ComponentCard
          name="NATS"
          status={nats.status || "unhealthy"}
          description={nats.description || "Message bus connectivity"}
          metricValue={nats.latency_ms != null ? `${nats.latency_ms}ms` : "--"}
          metricLabel="Latency"
        />
        <ComponentCard
          name="Database"
          status={db.status || "unhealthy"}
          description={db.description || "PostgreSQL connection pool"}
          metricValue={db.pool_utilization_pct != null ? `${db.pool_utilization_pct}%` : "--"}
          metricLabel="Pool Utilization"
        />
        <ComponentCard
          name="Pipeline"
          status={pipeline.status || "unhealthy"}
          description={pipeline.description || "Event processing pipeline"}
          metricValue={pipeline.event_rate != null ? `${pipeline.event_rate}/s` : "--"}
          metricLabel="Event Rate"
        />
      </div>

      {/* Decoy Status */}
      <div style={s.panel}>
        <div style={s.sectionTitle}>Decoy Status</div>
        <div style={s.panelBody}>
          {decoys.length === 0 ? (
            <div style={s.empty}>No decoy health data available</div>
          ) : (
            <table style={s.table} aria-label="Decoy status overview">
              <thead>
                <tr>
                  <th style={s.th} scope="col">
                    Name
                  </th>
                  <th style={s.th} scope="col">
                    Type
                  </th>
                  <th style={s.th} scope="col">
                    Status
                  </th>
                  <th style={s.th} scope="col">
                    Last Event
                  </th>
                  <th style={{ ...s.th, textAlign: "right" }} scope="col">
                    Events/hr
                  </th>
                  <th style={{ ...s.th, textAlign: "right" }} scope="col">
                    Active Sessions
                  </th>
                </tr>
              </thead>
              <tbody>
                {decoys.map((d, i) => (
                  <tr key={d.name || i}>
                    <td style={s.td}>
                      <span style={{ ...s.mono, fontWeight: 500, color: "var(--text-bright)" }}>
                        {d.name || "--"}
                      </span>
                    </td>
                    <td style={s.td}>
                      <span style={s.mono}>{d.type || "--"}</span>
                    </td>
                    <td style={s.td}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                        <span
                          style={{
                            width: 8,
                            height: 8,
                            borderRadius: "50%",
                            backgroundColor: DECOY_STATUS_COLOR[d.status] || "var(--text-muted)",
                            flexShrink: 0,
                          }}
                        />
                        <span style={{ ...s.mono, color: "var(--text)" }}>
                          {d.status || "unknown"}
                        </span>
                      </span>
                    </td>
                    <td style={s.td}>
                      <span style={{ ...s.mono, color: "var(--text-dim)" }}>
                        {formatRelativeTime(d.last_event)}
                      </span>
                    </td>
                    <td style={{ ...s.td, textAlign: "right" }}>
                      <span style={{ ...s.mono, color: "var(--text-dim)" }}>
                        {d.events_per_hour ?? "--"}
                      </span>
                    </td>
                    <td style={{ ...s.td, textAlign: "right" }}>
                      <span style={{ ...s.mono, color: "var(--text-dim)" }}>
                        {d.active_sessions ?? "--"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Alerts Summary */}
      <div style={s.panel}>
        <div style={s.sectionTitle}>Alerts Summary (Last Hour)</div>
        <div style={s.alertsGrid}>
          {ALERT_LEVELS.map((level) => (
            <div key={level.key} style={s.alertCard(level.bg, level.fg)}>
              <div style={s.alertCount(level.fg)}>{alerts[level.key] ?? 0}</div>
              <div style={s.alertLabel}>{level.label}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
