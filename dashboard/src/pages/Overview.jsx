import React, { useMemo, useEffect, useRef, useState, Suspense } from "react";
import { Link } from "react-router-dom";
import StatCard from "../components/StatCard";
import Skeleton, { SkeletonCard, SkeletonTable } from "../components/Skeleton";
import MitreHeatmap from "../components/MitreHeatmap";
import { SeverityDot } from "../components/SeverityBadge";
import { resolveIP, resolveCommand, fmtTime } from "../utils";
import useCSSVars from "../hooks/useCSSVar";

const LazyEventChart = React.lazy(() => import("../components/OverviewEventChart"));
// LazyPieChart removed -- replaced with inline stacked bar chart

/**
 * Overview page.
 *
 * Props:
 *   stats     -- from /api/stats (polled)
 *   mitre     -- from /api/mitre (polled)
 *   sseEvents -- live SSE event buffer (newest first)
 *   eventCount -- total SSE events received
 */

const s = {
  page: {
    animation: "fadeIn 0.3s ease",
    display: "flex",
    flexDirection: "column",
    gap: 20,
  },
  statsGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(6, 1fr)",
    gap: 16,
  },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "1fr 1fr",
    gap: 20,
  },
  panel: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    padding: 0,
    overflow: "visible",
  },
  panelHeader: {
    fontSize: 11,
    fontWeight: 600,
    letterSpacing: "0.06em",
    color: "var(--text-dim)",
    padding: "14px 20px 12px 20px",
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    borderBottom: "1px solid var(--border)",
    textTransform: "uppercase",
  },
  panelBody: {
    padding: "16px 20px 20px 20px",
  },

  /* Live indicator */
  liveTag: {
    display: "inline-flex",
    alignItems: "center",
    gap: 6,
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.06em",
    color: "var(--red)",
  },
  liveDot: {
    width: 6,
    height: 6,
    borderRadius: "50%",
    backgroundColor: "var(--red)",
    animation: "pulse 1.5s ease-in-out infinite",
    display: "inline-block",
  },

  /* Feed */
  feedWrap: {
    maxHeight: 320,
    overflowY: "auto",
    background: "var(--term-bg)",
    borderRadius: 4,
    padding: "6px 0",
  },
  feedRow: (severity) => ({
    display: "grid",
    gridTemplateColumns: "72px 6px auto 1fr",
    gap: 10,
    alignItems: "center",
    fontSize: 11,
    fontFamily: "var(--mono)",
    padding: "5px 12px",
    borderLeft:
      severity === "critical"
        ? "2px solid var(--red)"
        : severity === "high"
          ? "2px solid var(--orange)"
          : "2px solid transparent",
    transition: "background 0.15s",
  }),
  feedTime: {
    color: "var(--text-muted)",
    fontFamily: "var(--mono)",
    fontSize: 10,
    letterSpacing: "0.02em",
    flexShrink: 0,
  },
  feedDecoy: {
    display: "inline-block",
    fontFamily: "var(--mono)",
    fontSize: 10,
    fontWeight: 500,
    padding: "1px 6px",
    borderRadius: 3,
    background: "var(--blue-dim)",
    color: "var(--blue)",
    whiteSpace: "nowrap",
  },
  feedInfo: {
    display: "flex",
    alignItems: "center",
    gap: 6,
    overflow: "hidden",
  },
  feedType: {
    color: "var(--text)",
    fontSize: 11,
    fontWeight: 500,
  },
  feedDetail: {
    color: "var(--text-muted)",
    fontSize: 10,
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
    fontFamily: "var(--mono)",
  },
  feedEmpty: {
    color: "var(--text-muted)",
    fontSize: 11,
    textAlign: "center",
    padding: "36px 20px",
    fontFamily: "var(--mono)",
  },
  eventBadge: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-muted)",
    fontWeight: 400,
  },

  chartPanel: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    padding: 0,
    overflow: "hidden",
  },
  chartBody: {
    padding: "12px 8px 8px 0",
  },
  responsiveStyle: `
    @media (max-width: 1200px) {
      .ov-stats-grid { grid-template-columns: repeat(3, 1fr) !important; }
    }
    @media (max-width: 768px) {
      .ov-stats-grid { grid-template-columns: repeat(2, 1fr) !important; }
      .ov-two-col { grid-template-columns: 1fr !important; }
    }
    .ov-feed-wrap::-webkit-scrollbar { width: 5px; }
    .ov-feed-wrap::-webkit-scrollbar-track { background: var(--term-bg); }
    .ov-feed-wrap::-webkit-scrollbar-thumb {
      background: var(--border-light);
      border-radius: 3px;
    }
    .ov-feed-row:hover {
      background: var(--bg-hover) !important;
    }
  `,
};

function FeedRow({ a }) {
  return (
    <div className="ov-feed-row" style={s.feedRow(a.severity)}>
      <span style={s.feedTime}>{a.time}</span>
      <SeverityDot severity={a.severity} size={6} />
      <div style={s.feedInfo}>
        {a.decoy && a.decoy !== "--" ? (
          <Link
            to={`/sessions?q=${encodeURIComponent(a.decoy)}`}
            style={{ ...s.feedDecoy, textDecoration: "none", cursor: "pointer" }}
            onClick={(e) => e.stopPropagation()}
            onMouseOver={(e) => {
              e.currentTarget.style.textDecoration = "underline";
            }}
            onMouseOut={(e) => {
              e.currentTarget.style.textDecoration = "none";
            }}
          >
            {a.decoy}
          </Link>
        ) : (
          <span style={s.feedDecoy}>{a.decoy}</span>
        )}
        <span style={s.feedType}>{a.type}</span>
      </div>
      <span style={s.feedDetail} title={a.detail}>
        {a.detail}
      </span>
    </div>
  );
}

/** Bucket SSE events by minute for time-series chart */
function bucketByMinute(events) {
  const map = {};
  for (const ev of events) {
    const ts = ev.ts || ev.payload?.timestamp;
    if (!ts) continue;
    const d = new Date(ts);
    const key = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
    map[key] = (map[key] || 0) + 1;
  }
  return Object.entries(map)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([time, count]) => ({ time, count }));
}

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

/** Group MITRE techniques by tactic with technique breakdown */
function groupByTactic(techniques) {
  const map = {};
  for (const t of techniques) {
    const tactic = t.tactic || "Unknown";
    if (!map[tactic]) map[tactic] = { total: 0, techniques: [] };
    const count = t.count || 1;
    map[tactic].total += count;
    map[tactic].techniques.push({ name: t.technique_name || t.technique_id || "?", count });
  }
  return Object.entries(map)
    .map(([name, data]) => ({ name, value: data.total, techniques: data.techniques }))
    .sort((a, b) => b.value - a.value);
}

export default function Overview({ stats, mitre, sseEvents = [], eventCount = 0 }) {
  const feedRef = useRef(null);
  const [prevCount, setPrevCount] = useState(0);
  const colors = useCSSVars(["--accent", "--border", "--text-dim", "--bg-panel"]);

  // Track event counts over time for sparklines (rolling 10-point windows)
  const eventTrendRef = useRef([]);
  const prevEventCountRef = useRef(0);
  useEffect(() => {
    const delta = eventCount - prevEventCountRef.current;
    if (delta > 0 || eventTrendRef.current.length === 0) {
      eventTrendRef.current = [...eventTrendRef.current, delta].slice(-10);
    }
    prevEventCountRef.current = eventCount;
  }, [eventCount]);

  useEffect(() => {
    if (sseEvents.length > prevCount && feedRef.current) {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
    setPrevCount(sseEvents.length);
  }, [sseEvents.length, prevCount]);

  const alertFeed = useMemo(() => {
    return sseEvents
      .filter((ev) => {
        const p = ev.payload || {};
        const sev = p.severity || "info";
        return sev !== "info";
      })
      .slice(0, 30)
      .map((ev) => {
        const p = ev.payload || {};
        return {
          time: fmtTime(ev.ts || p.timestamp),
          severity: p.severity || "info",
          decoy: p.decoy_name || "--",
          type: p.event_type || "?",
          detail: resolveCommand(p) || resolveIP(p) || "",
        };
      });
  }, [sseEvents]);

  const timeSeries = useMemo(() => bucketByMinute(sseEvents), [sseEvents]);
  const techniques = useMemo(() => mitre?.techniques || [], [mitre]);
  const tacticData = useMemo(() => groupByTactic(techniques), [techniques]);
  const st = stats || {};
  const eventTrend = eventTrendRef.current.length >= 2 ? eventTrendRef.current : undefined;

  return (
    <div style={s.page}>
      <style>{s.responsiveStyle}</style>

      {/* Stats strip */}
      <div className="ov-stats-grid" style={s.statsGrid}>
        {stats === null ? (
          <>
            <SkeletonCard />
            <SkeletonCard />
            <SkeletonCard />
            <SkeletonCard />
            <SkeletonCard />
            <SkeletonCard />
          </>
        ) : (
          <>
            <Link to="/sessions" style={{ textDecoration: "none", color: "inherit" }}>
              <StatCard label="Sessions" value={st.total_sessions ?? "--"} />
            </Link>
            <StatCard label="Active Now" value={st.active_sessions ?? "--"} />
            <StatCard label="Events / 24h" value={st.total_events ?? "--"} trend={eventTrend} />
            <StatCard label="Unique IPs / 24h" value={st.unique_ips ?? "--"} />
            <Link to="/sessions?severity=high" style={{ textDecoration: "none", color: "inherit" }}>
              <StatCard label="High / Crit (24h)" value={st.high_sev_24h ?? "--"} />
            </Link>
            <Link to="/intelligence" style={{ textDecoration: "none", color: "inherit" }}>
              <StatCard label="Techniques" value={techniques.length || "--"} />
            </Link>
          </>
        )}
      </div>

      {/* Event Volume Chart */}
      {timeSeries.length > 1 && (
        <div style={s.chartPanel}>
          <div style={s.panelHeader}>
            <span>EVENT VOLUME</span>
            <span style={s.eventBadge}>{eventCount} events</span>
          </div>
          <div style={s.chartBody}>
            <Suspense fallback={<Skeleton height={160} />}>
              <LazyEventChart timeSeries={timeSeries} colors={colors} />
            </Suspense>
          </div>
        </div>
      )}

      <div className="ov-two-col" style={s.twoCol}>
        {/* Alert Feed */}
        <div style={s.panel}>
          <div style={s.panelHeader}>
            <span>LIVE EVENT FEED</span>
            <span style={s.liveTag}>
              <span style={s.liveDot} />
              LIVE
              {eventCount > 0 && <span style={s.eventBadge}>{eventCount} total</span>}
            </span>
          </div>
          <div style={s.panelBody}>
            {stats === null && sseEvents.length === 0 ? (
              <SkeletonTable rows={5} />
            ) : (
              <div ref={feedRef} className="ov-feed-wrap" style={s.feedWrap}>
                {alertFeed.length === 0 && (
                  <div style={s.feedEmpty}>
                    Listening for events... deploy decoys to see live alerts.
                  </div>
                )}
                {alertFeed.map((a, i) => (
                  <FeedRow key={i} a={a} />
                ))}
              </div>
            )}
          </div>
        </div>

        {/* MITRE Heatmap - overflow visible for tooltips */}
        <div style={{ ...s.panel, overflow: "visible" }}>
          <div style={s.panelHeader}>
            <span>MITRE ATT&CK - 7 DAY HEATMAP</span>
            {techniques.length > 0 && (
              <span style={s.eventBadge}>{techniques.length} techniques</span>
            )}
          </div>
          <div style={s.panelBody}>
            <MitreHeatmap techniques={techniques} />
          </div>
        </div>
      </div>

      {/* MITRE Technique Distribution -- Horizontal bar list by tactic */}
      {tacticData.length > 0 && (
        <div style={s.panel}>
          <div style={s.panelHeader}>
            <span>TECHNIQUE DISTRIBUTION BY TACTIC</span>
            <span style={s.eventBadge}>{tacticData.length} tactics</span>
          </div>
          <div style={s.panelBody}>
            {(() => {
              const maxVal = Math.max(...tacticData.map((t) => t.value), 1);
              return tacticData.map((tactic, ti) => (
                <div
                  key={tactic.name}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "140px 1fr 36px",
                    gap: 10,
                    alignItems: "center",
                    padding: "6px 0",
                  }}
                >
                  <span
                    style={{
                      fontFamily: "var(--mono)",
                      fontSize: 11,
                      color: "var(--text)",
                      fontWeight: 500,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                    title={tactic.name}
                  >
                    {tactic.name}
                  </span>
                  <div
                    style={{
                      position: "relative",
                      height: 6,
                      background: "var(--bg)",
                      borderRadius: 3,
                      overflow: "hidden",
                    }}
                    title={tactic.techniques.map((t) => `${t.name}: ${t.count}`).join(", ")}
                  >
                    <div
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        height: "100%",
                        width: `${(tactic.value / maxVal) * 100}%`,
                        background: TACTIC_COLORS[ti % TACTIC_COLORS.length],
                        borderRadius: 3,
                        transition: "width 0.6s ease",
                      }}
                    />
                  </div>
                  <span
                    style={{
                      fontFamily: "var(--mono)",
                      fontSize: 10,
                      color: "var(--text-dim)",
                      textAlign: "right",
                      fontWeight: 500,
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {tactic.value}
                  </span>
                </div>
              ));
            })()}
          </div>
        </div>
      )}
    </div>
  );
}
