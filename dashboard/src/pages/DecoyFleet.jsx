import { useState } from "react";
import StatCard from "../components/StatCard";
import { SkeletonCard, SkeletonTable } from "../components/Skeleton";
import TierBadge from "../components/TierBadge";
import StatusIndicator from "../components/StatusIndicator";

/**
 * DecoyFleet page -- card grid layout with fleet overview stats
 * and individual decoy cards.
 *
 * Props:
 *   sessions - from /api/sessions (used to derive per-decoy stats)
 *   stats    - from /api/stats
 */

function timeAgo(iso) {
  if (!iso) return "--";
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

const STATUS_COLORS = {
  active: "var(--green)",
  stale: "var(--amber)",
  offline: "var(--red)",
};

const styles = {
  page: {
    animation: "fadeIn 0.3s ease",
    padding: "0 0 24px 0",
  },
  statsRow: {
    display: "grid",
    gridTemplateColumns: "repeat(4, 1fr)",
    gap: 14,
    marginBottom: 20,
  },
  sectionHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 14,
  },
  sectionTitle: {
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.06em",
    color: "var(--text-dim)",
    textTransform: "uppercase",
  },
  filters: {
    display: "flex",
    gap: 6,
  },
  filterBtn: (active) => ({
    background: active ? "var(--bg-hover)" : "var(--bg)",
    border: `1px solid ${active ? "var(--border-light)" : "var(--border)"}`,
    color: active ? "var(--text)" : "var(--text-dim)",
    padding: "4px 12px",
    borderRadius: 4,
    fontSize: 10,
    cursor: "pointer",
    fontFamily: "var(--mono)",
    fontWeight: active ? 600 : 400,
    transition: "all 0.15s",
  }),
  decoyCard: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: "var(--panel-radius)",
    padding: "14px 18px",
  },
  cardName: {
    fontSize: 14,
    fontWeight: 500,
    color: "var(--text-bright)",
    lineHeight: 1.2,
    marginBottom: 8,
  },
  badgeRow: {
    display: "flex",
    gap: 6,
    flexWrap: "wrap",
    alignItems: "center",
  },
  typeBadge: {
    display: "inline-block",
    padding: "2px 6px",
    borderRadius: 3,
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.05em",
    background: "var(--cyan-dim)",
    color: "var(--cyan)",
    textTransform: "uppercase",
    fontFamily: "var(--mono)",
    lineHeight: 1.4,
  },
  statusInline: {
    display: "inline-flex",
    alignItems: "center",
    gap: 4,
    fontSize: 11,
  },
  statusDot: (color) => ({
    width: 6,
    height: 6,
    borderRadius: "50%",
    background: color,
    flexShrink: 0,
  }),
  statusLabel: (color) => ({
    fontSize: 11,
    color,
    textTransform: "capitalize",
  }),
  statsLine: {
    display: "flex",
    gap: 14,
    marginTop: 10,
    fontSize: 11,
    color: "var(--text-dim)",
    fontFamily: "var(--mono)",
  },
  emptyState: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: "var(--panel-radius)",
    padding: "48px 24px",
    textAlign: "center",
    gridColumn: "1 / -1",
  },
  emptyTitle: {
    fontSize: 14,
    fontWeight: 500,
    color: "var(--text)",
    marginBottom: 8,
  },
  emptyDesc: {
    fontSize: 12,
    color: "var(--text-dim)",
    lineHeight: 1.6,
  },
};

const responsiveCSS = `
  .decoy-fleet-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 12px;
  }
  @media (max-width: 1024px) {
    .decoy-fleet-grid {
      grid-template-columns: repeat(2, 1fr);
    }
  }
  @media (max-width: 640px) {
    .decoy-fleet-grid {
      grid-template-columns: 1fr;
    }
  }
`;

function deriveFleet(sessions = []) {
  const decoyMap = {};

  for (const sess of sessions) {
    const name = sess.decoy_name || "unknown";
    if (!decoyMap[name]) {
      decoyMap[name] = {
        name,
        tier: sess.decoy_tier || 2,
        type: sess.protocol || "ssh",
        status: "active",
        sessions: 0,
        events: 0,
        alerts: 0,
        lastActivity: null,
      };
    }
    decoyMap[name].sessions += 1;
    decoyMap[name].events += sess.event_count || 1;

    const ts = sess.last_activity || sess.started;
    if (
      ts &&
      (!decoyMap[name].lastActivity || new Date(ts) > new Date(decoyMap[name].lastActivity))
    ) {
      decoyMap[name].lastActivity = ts;
    }

    const sev = sess.max_severity;
    if (sev === "critical" || sev === "high") {
      decoyMap[name].alerts += 1;
    }
  }

  const now = Date.now();
  for (const d of Object.values(decoyMap)) {
    if (!d.lastActivity) {
      d.status = "offline";
    } else {
      const age = now - new Date(d.lastActivity).getTime();
      if (age < 5 * 60 * 1000) d.status = "active";
      else if (age < 30 * 60 * 1000) d.status = "stale";
      else d.status = "active";
    }
  }

  return Object.values(decoyMap);
}

function DecoyCard({ decoy }) {
  const statusColor = STATUS_COLORS[decoy.status] || STATUS_COLORS.active;
  const typeLabel = (decoy.type || "ssh").toUpperCase();

  return (
    <div
      style={styles.decoyCard}
      role="article"
      aria-label={`Decoy ${decoy.name}, ${decoy.status}`}
    >
      <div style={styles.cardName}>{decoy.name}</div>
      <div style={styles.badgeRow}>
        <span style={styles.typeBadge}>{typeLabel}</span>
        <TierBadge tier={decoy.tier} />
        <span style={styles.statusInline}>
          <span style={styles.statusDot(statusColor)} />
          <span style={styles.statusLabel(statusColor)}>{decoy.status}</span>
        </span>
      </div>
      <div style={styles.statsLine}>
        <span>{decoy.sessions} sessions</span>
        <span>{decoy.events} events</span>
        <span>{decoy.lastActivity ? timeAgo(decoy.lastActivity) : "no activity"}</span>
      </div>
    </div>
  );
}

export default function DecoyFleet({ sessions, stats }) {
  const [filter, setFilter] = useState("All");
  const sessionList = sessions?.sessions || [];
  const fleet = deriveFleet(sessionList);

  const filtered =
    filter === "All" ? fleet : fleet.filter((d) => d.tier === parseInt(filter.replace("T", "")));

  const totalDecoys = fleet.length;
  const activeDecoys = fleet.filter((d) => d.status === "active").length;
  const offlineDecoys = fleet.filter((d) => d.status === "offline").length;
  const tier1 = fleet.filter((d) => d.tier === 1).length;
  const tier2 = fleet.filter((d) => d.tier === 2).length;
  const tier3 = fleet.filter((d) => d.tier === 3).length;

  if (sessions === null) {
    return (
      <div style={styles.page}>
        <style>{responsiveCSS}</style>
        <div style={styles.statsRow}>
          <SkeletonCard />
          <SkeletonCard />
          <SkeletonCard />
          <SkeletonCard />
        </div>
        <SkeletonTable rows={6} />
      </div>
    );
  }

  return (
    <div style={styles.page}>
      <style>{responsiveCSS}</style>

      <div style={styles.statsRow} role="region" aria-label="Fleet statistics">
        <StatCard label="Total Decoys" value={totalDecoys} />
        <StatCard
          label="Active"
          value={activeDecoys}
          sub={totalDecoys > 0 ? `${Math.round((activeDecoys / totalDecoys) * 100)}%` : undefined}
        />
        <StatCard label="Offline" value={offlineDecoys} />
        <StatCard label="By Tier" value={`${tier1} / ${tier2} / ${tier3}`} sub="T1 / T2 / T3" />
      </div>

      <div style={styles.sectionHeader}>
        <span style={styles.sectionTitle}>DECOY FLEET</span>
        <div style={styles.filters} role="tablist" aria-label="Filter decoys by tier">
          {["All", "T1", "T2", "T3"].map((f) => (
            <button
              key={f}
              style={styles.filterBtn(filter === f)}
              onClick={() => setFilter(f)}
              role="tab"
              aria-selected={filter === f}
              aria-label={f === "All" ? "Show all tiers" : `Show Tier ${f.replace("T", "")} only`}
            >
              {f}
            </button>
          ))}
        </div>
      </div>

      <div className="decoy-fleet-grid" role="list" aria-label="Decoy fleet">
        {filtered.length === 0 && (
          <div style={styles.emptyState} role="status">
            <div style={styles.emptyTitle}>
              {fleet.length === 0 ? "No decoys deployed" : "No decoys match this filter"}
            </div>
            <div style={styles.emptyDesc}>
              {fleet.length === 0
                ? "Deploy decoys using CICDecoy CRDs to populate the fleet view."
                : "Try selecting a different tier filter above."}
            </div>
          </div>
        )}
        {filtered.map((d) => (
          <DecoyCard key={d.name} decoy={d} />
        ))}
      </div>
    </div>
  );
}
