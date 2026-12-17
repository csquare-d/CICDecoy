import React, { useMemo, Suspense } from "react";
import { useNavigate, Link } from "react-router-dom";
import StatCard from "../components/StatCard";
import Skeleton, { SkeletonCard, SkeletonTable } from "../components/Skeleton";
import KillChainTimeline from "../components/KillChainTimeline";
import { formatDuration, downloadCSV } from "../utils";
import useCSSVars from "../hooks/useCSSVar";

const LazyGeoChart = React.lazy(() => import("../components/IntelligenceGeoChart"));
const LazyHistChart = React.lazy(() => import("../components/IntelligenceHistChart"));

/**
 * Intelligence page.
 *
 * Four sections: Top Attackers, Kill Chains, Geo, Duration Histogram.
 *
 * Props:
 *   killChains — from /api/kill-chains
 *   topIPs     — from /api/top-ips
 *   engage     — from /api/engage
 *   geo        — from /api/geo
 *   histogram  — from /api/duration-histogram
 */

const _SEV_ORDER = ["critical", "high", "medium", "low", "info"];

const s = {
  page: { animation: "fadeIn 0.3s ease" },
  statsRow: {
    display: "grid",
    gridTemplateColumns: "repeat(3, 1fr)",
    gap: 12,
    marginBottom: 20,
  },
  sectionTitle: {
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.05em",
    color: "var(--text-muted)",
    textTransform: "uppercase",
    marginBottom: 12,
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
  },
  sectionCount: {
    fontSize: 10,
    fontWeight: 400,
    color: "var(--text-muted)",
    letterSpacing: "0.5px",
  },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "1fr 1fr",
    gap: 20,
    marginBottom: 20,
  },
  panel: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    padding: 16,
    overflow: "hidden",
  },
  panelBody: { maxHeight: 380, overflowY: "auto" },
  // ── Top Attackers table ──
  attackerTable: { width: "100%", borderCollapse: "collapse" },
  atkTh: {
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
  atkTd: {
    padding: "8px 12px",
    borderBottom: "1px solid rgba(28,28,30,0.3)",
    verticalAlign: "middle",
    fontSize: 11,
  },
  atkIp: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    fontWeight: 500,
  },
  atkTopRow: {},
  atkSev: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    fontWeight: 600,
    padding: "2px 7px",
    borderRadius: 10,
    textTransform: "uppercase",
    letterSpacing: "0.3px",
    whiteSpace: "nowrap",
  },
  // ── Kill chain session ──
  kcSession: {
    padding: "14px 0",
    borderBottom: "1px solid var(--border)",
    cursor: "pointer",
    transition: "background 0.15s",
    borderRadius: 4,
  },
  kcHeader: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 10,
  },
  kcMeta: { fontFamily: "var(--mono)", fontSize: 11, color: "var(--text-dim)" },
  kcMetaStrong: { color: "var(--text-bright)", fontWeight: 600 },
  kcStats: {
    display: "flex",
    gap: 16,
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-muted)",
    textTransform: "uppercase",
    letterSpacing: "0.5px",
  },
  // ── Geo table ──
  geoTable: { width: "100%", borderCollapse: "collapse" },
  geoTh: {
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
  geoTd: {
    padding: "8px 12px",
    borderBottom: "1px solid rgba(28,28,30,0.3)",
    verticalAlign: "middle",
    fontSize: 11,
  },
  geoName: {
    fontSize: 11,
    color: "var(--text)",
    fontWeight: 500,
  },
  geoCode: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    color: "var(--text-dim)",
    marginLeft: 6,
  },
  geoBarBg: {
    height: 8,
    background: "var(--bg)",
    borderRadius: 4,
    overflow: "hidden",
    minWidth: 60,
  },
  geoBar: (pct) => ({
    height: "100%",
    borderRadius: 2,
    width: `${pct}%`,
    background: "var(--accent)",
    transition: "width 0.6s ease",
  }),
  geoVal: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-dim)",
    textAlign: "right",
  },
  // ── Histogram ──
  histWrap: { padding: "4px 0" },
  histSummary: {
    display: "flex",
    alignItems: "center",
    gap: 0,
    paddingBottom: 12,
    marginBottom: 10,
    borderBottom: "1px solid rgba(28,28,30,0.4)",
    fontSize: 11,
  },
  histStat: { fontFamily: "var(--mono)", fontSize: 11, color: "var(--text-dim)" },
  histStatSep: {
    margin: "0 10px",
    color: "var(--text-muted)",
    fontSize: 11,
    userSelect: "none",
  },
  histStatStrong: { color: "var(--text-bright)", fontWeight: 600 },
  histRow: {
    display: "grid",
    gridTemplateColumns: "56px 1fr 40px",
    gap: 10,
    alignItems: "center",
    height: 32,
  },
  histLabel: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-dim)",
    textAlign: "right",
  },
  histBarBg: {
    height: 14,
    background: "var(--bg)",
    borderRadius: 7,
    overflow: "hidden",
  },
  histCount: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-dim)",
    textAlign: "right",
    fontWeight: 500,
  },
  empty: {
    padding: "36px 20px",
    textAlign: "center",
    color: "var(--text-muted)",
    fontSize: 11,
    fontFamily: "var(--mono)",
  },
  exportBtn: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    fontWeight: 500,
    color: "var(--text-dim)",
    background: "none",
    border: "1px solid var(--border)",
    borderRadius: 4,
    padding: "3px 8px",
    cursor: "pointer",
    transition: "all 0.15s",
    letterSpacing: "0.3px",
    textTransform: "uppercase",
  },
  barBg: {
    height: 6,
    background: "var(--bg)",
    borderRadius: 3,
    overflow: "hidden",
  },
  ipBar: (pct) => ({
    height: "100%",
    borderRadius: 2,
    width: `${pct}%`,
    background: "var(--accent)",
    transition: "width 0.6s ease",
  }),
};

function sevColor(sev) {
  const map = {
    critical: { bg: "var(--red-dim)", fg: "var(--red)" },
    high: { bg: "var(--orange-dim)", fg: "var(--orange)" },
    medium: { bg: "var(--amber-dim)", fg: "var(--amber)" },
    low: { bg: "var(--green-dim)", fg: "var(--green)" },
    info: { bg: "rgba(110,118,129,0.08)", fg: "var(--text-dim)" },
  };
  return map[sev] || map.info;
}

export default function Intelligence({ killChains, topIPs, engage, geo, histogram }) {
  const navigate = useNavigate();
  const colors = useCSSVars([
    "--accent",
    "--border",
    "--text-dim",
    "--text-muted",
    "--bg-panel",
    "--blue",
    "--green",
    "--amber",
  ]);

  const kcSessions = killChains?.sessions || [];
  const ips = topIPs?.ips || [];
  const engageData = engage?.engage || [];
  const countries = useMemo(() => geo?.countries || [], [geo]);
  const hist = useMemo(() => histogram || {}, [histogram]);
  const buckets = useMemo(() => hist.buckets || [], [hist]);

  // Top 10 countries for horizontal bar chart
  const topCountries = useMemo(
    () =>
      countries.slice(0, 10).map((c) => ({
        name: c.country_name || c.country_code,
        sessions: c.sessions,
      })),
    [countries],
  );

  // Histogram data
  const histChartData = useMemo(
    () =>
      buckets.map((b) => ({
        label: b.label,
        count: b.count,
      })),
    [buckets],
  );

  return (
    <div style={s.page}>
      {/* Stats row */}
      <div style={s.statsRow}>
        {killChains === null && topIPs === null && geo === null ? (
          <>
            <SkeletonCard />
            <SkeletonCard />
            <SkeletonCard />
          </>
        ) : (
          <>
            <StatCard label="Kill Chains Detected" value={kcSessions.length} />
            <StatCard label="Unique Attacker IPs" value={ips.length} />
            <StatCard label="Countries (7d)" value={countries.length} />
          </>
        )}
      </div>

      {/* Top Attackers + Kill Chains */}
      <div style={s.twoCol}>
        {/* ── Top Attackers ── */}
        <div style={s.panel}>
          <div style={s.sectionTitle}>
            <span>Top Attackers</span>
            <span style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <button
                style={s.exportBtn}
                onClick={() => {
                  const rows = ips.map((ip) => [
                    ip.source_ip,
                    ip.sessions,
                    ip.max_severity || "info",
                    ip.events,
                  ]);
                  downloadCSV(rows, ["ip", "sessions", "severity", "events"], "top_attackers.csv");
                }}
                onMouseOver={(e) => {
                  e.currentTarget.style.borderColor = "var(--text-dim)";
                }}
                onMouseOut={(e) => {
                  e.currentTarget.style.borderColor = "var(--border)";
                }}
              >
                Export CSV
              </button>
              <span style={s.sectionCount}>{ips.length} IPs (24h)</span>
            </span>
          </div>
          <div style={s.panelBody}>
            {topIPs === null ? (
              <SkeletonTable rows={5} />
            ) : ips.length === 0 ? (
              <div style={s.empty}>No attacker data yet</div>
            ) : (
              <table style={s.attackerTable} aria-label="Top attacker IP addresses">
                <thead>
                  <tr>
                    <th style={s.atkTh} scope="col">
                      IP Address
                    </th>
                    <th style={s.atkTh} scope="col">
                      Sessions
                    </th>
                    <th style={s.atkTh} scope="col">
                      Severity
                    </th>
                    <th style={{ ...s.atkTh, textAlign: "right" }} scope="col">
                      Events
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {ips.map((ip, i) => {
                    const sc = sevColor(ip.max_severity);
                    const isTop = i === 0;
                    return (
                      <tr key={i} style={isTop ? s.atkTopRow : {}}>
                        <td style={s.atkTd}>
                          <Link
                            to={`/sessions?q=${encodeURIComponent(ip.source_ip)}`}
                            style={{
                              ...s.atkIp,
                              color: isTop ? "var(--red)" : "var(--text)",
                              textDecoration: "none",
                            }}
                            onMouseOver={(e) => {
                              e.currentTarget.style.textDecoration = "underline";
                            }}
                            onMouseOut={(e) => {
                              e.currentTarget.style.textDecoration = "none";
                            }}
                          >
                            {ip.source_ip}
                          </Link>
                        </td>
                        <td style={{ ...s.atkTd, fontFamily: "var(--mono)", fontSize: 11 }}>
                          {ip.sessions}
                        </td>
                        <td style={s.atkTd}>
                          <span
                            style={{
                              ...s.atkSev,
                              background: sc.bg,
                              color: sc.fg,
                            }}
                          >
                            {ip.max_severity || "info"}
                          </span>
                        </td>
                        <td
                          style={{
                            ...s.atkTd,
                            fontFamily: "var(--mono)",
                            fontSize: 11,
                            textAlign: "right",
                            color: "var(--text-dim)",
                          }}
                        >
                          {ip.events}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* ── Kill Chains ── */}
        <div style={s.panel}>
          <div style={s.sectionTitle}>
            Kill Chains
            <span style={s.sectionCount}>{kcSessions.length} sessions</span>
          </div>
          <div style={s.panelBody}>
            {killChains === null ? (
              <SkeletonTable rows={4} />
            ) : kcSessions.length === 0 ? (
              <div style={s.empty}>No kill chain sessions detected yet</div>
            ) : (
              kcSessions.map((session) => (
                <div
                  key={session.session_id}
                  style={s.kcSession}
                  onClick={() => navigate(`/sessions?replay=${session.session_id}`)}
                  onMouseOver={(e) => (e.currentTarget.style.background = "var(--bg-hover)")}
                  onMouseOut={(e) => (e.currentTarget.style.background = "transparent")}
                >
                  <div style={s.kcHeader}>
                    <div style={s.kcMeta}>
                      <span style={s.kcMetaStrong}>{session.source_ip}</span>
                      {session.auth_username && <span> / {session.auth_username}</span>}
                      <span> @ {session.decoy_name}</span>
                    </div>
                    <div style={s.kcStats}>
                      <span>{session.command_count} cmds</span>
                      <span>{formatDuration(session.duration_seconds)}</span>
                      <span>{session.phase_count} phases</span>
                    </div>
                  </div>
                  <KillChainTimeline phases={session.phases || []} />
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Geo + Histogram */}
      <div style={s.twoCol}>
        {/* ── Source Geography (horizontal bar chart) ── */}
        <div style={s.panel}>
          <div style={s.sectionTitle}>
            Source Geography
            <span style={s.sectionCount}>{countries.length} countries (7d)</span>
          </div>
          {geo === null ? (
            <SkeletonTable rows={5} />
          ) : topCountries.length === 0 ? (
            <div style={s.empty}>No geo data yet</div>
          ) : (
            <>
              <div style={{ padding: "8px 12px 8px 0" }}>
                <Suspense fallback={<Skeleton height={Math.max(topCountries.length * 32, 120)} />}>
                  <LazyGeoChart topCountries={topCountries} colors={colors} />
                </Suspense>
              </div>
              {countries.length > 0 && (
                <div style={{ marginTop: 14, maxHeight: 220, overflowY: "auto" }}>
                  <table style={s.geoTable} aria-label="Source geography breakdown">
                    <thead>
                      <tr>
                        <th style={s.geoTh} scope="col">
                          Country
                        </th>
                        <th style={s.geoTh} scope="col">
                          Sessions
                        </th>
                        <th style={s.geoTh} scope="col">
                          Unique IPs
                        </th>
                        <th style={{ ...s.geoTh, textAlign: "right" }} scope="col">
                          Avg Duration
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {countries.map((c, i) => (
                        <tr key={i}>
                          <td style={s.geoTd}>
                            <span style={s.geoName}>{c.country_name || c.country_code}</span>
                            {c.country_code && <span style={s.geoCode}>{c.country_code}</span>}
                          </td>
                          <td style={{ ...s.geoTd, fontFamily: "var(--mono)", fontSize: 11 }}>
                            {c.sessions}
                          </td>
                          <td style={{ ...s.geoTd, fontFamily: "var(--mono)", fontSize: 11 }}>
                            {c.unique_ips ?? "--"}
                          </td>
                          <td
                            style={{
                              ...s.geoTd,
                              fontFamily: "var(--mono)",
                              fontSize: 11,
                              textAlign: "right",
                              color: "var(--text-dim)",
                            }}
                          >
                            {formatDuration(c.avg_duration)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>

        {/* ── Duration Histogram ── */}
        <div style={s.panel}>
          <div style={s.sectionTitle}>
            Session Duration
            <span style={s.sectionCount}>{hist.total_sessions || 0} sessions</span>
          </div>
          {histogram === null ? (
            <SkeletonTable rows={5} />
          ) : buckets.length === 0 ? (
            <div style={s.empty}>No duration data yet</div>
          ) : (
            <div style={s.histWrap}>
              <div style={s.histSummary}>
                <div style={s.histStat}>
                  <span style={s.histStatStrong}>{hist.total_sessions}</span> sessions
                </div>
                <span style={s.histStatSep}>|</span>
                <div style={s.histStat}>
                  avg <span style={s.histStatStrong}>{formatDuration(hist.avg_seconds)}</span>
                </div>
                <span style={s.histStatSep}>|</span>
                <div style={s.histStat}>
                  median <span style={s.histStatStrong}>{formatDuration(hist.median_seconds)}</span>
                </div>
              </div>
              <Suspense fallback={<Skeleton height={200} />}>
                <LazyHistChart histChartData={histChartData} colors={colors} />
              </Suspense>
            </div>
          )}
        </div>
      </div>

      {/* Engage Effectiveness — full width */}
      {engageData.length > 0 && (
        <div style={s.panel}>
          <div style={s.sectionTitle}>
            Engage Effectiveness
            <span style={s.sectionCount}>{engageData.length} techniques</span>
          </div>
          <div style={s.panelBody}>
            <table
              style={{ width: "100%", borderCollapse: "collapse" }}
              aria-label="MITRE Engage technique effectiveness"
            >
              <thead>
                <tr>
                  <th style={s.atkTh} scope="col">
                    Technique
                  </th>
                  <th style={s.atkTh} scope="col">
                    Engage Activity
                  </th>
                  <th style={{ ...s.atkTh, textAlign: "center" }} scope="col">
                    Observed
                  </th>
                  <th style={{ ...s.atkTh, minWidth: 120 }} scope="col">
                    Effectiveness
                  </th>
                </tr>
              </thead>
              <tbody>
                {engageData.slice(0, 15).map((e, i) => {
                  const pct = Math.round(e.effectiveness * 100);
                  const color =
                    e.effectiveness > 0.7
                      ? "var(--green)"
                      : e.effectiveness > 0.4
                        ? "var(--amber)"
                        : "var(--red)";
                  return (
                    <tr key={i}>
                      <td style={{ ...s.atkTd }}>
                        <a
                          href={`https://attack.mitre.org/techniques/${(e.technique_id || "").replace(/\./g, "/")}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          style={{
                            fontFamily: "var(--mono)",
                            fontSize: 10,
                            color: "var(--accent)",
                            fontWeight: 500,
                            textDecoration: "none",
                          }}
                          onMouseOver={(ev) => {
                            ev.currentTarget.style.textDecoration = "underline";
                          }}
                          onMouseOut={(ev) => {
                            ev.currentTarget.style.textDecoration = "none";
                          }}
                        >
                          {e.technique_id}
                        </a>
                        <span
                          style={{
                            fontFamily: "var(--mono)",
                            fontSize: 10,
                            color: "var(--text-dim)",
                            marginLeft: 6,
                          }}
                        >
                          {e.technique_name}
                        </span>
                      </td>
                      <td
                        style={{
                          ...s.atkTd,
                          fontFamily: "var(--mono)",
                          fontSize: 10,
                        }}
                      >
                        <a
                          href={`https://engage.mitre.org/activity/${e.engage_id || (e.engage_activity || "").toLowerCase().replace(/\s+/g, "-")}/`}
                          target="_blank"
                          rel="noopener noreferrer"
                          style={{
                            color: "var(--accent)",
                            textDecoration: "none",
                          }}
                          onMouseOver={(ev) => {
                            ev.currentTarget.style.textDecoration = "underline";
                          }}
                          onMouseOut={(ev) => {
                            ev.currentTarget.style.textDecoration = "none";
                          }}
                        >
                          {e.engage_activity}
                        </a>
                      </td>
                      <td
                        style={{
                          ...s.atkTd,
                          fontFamily: "var(--mono)",
                          fontSize: 10,
                          color: "var(--text-dim)",
                          textAlign: "center",
                        }}
                      >
                        {e.times_observed}
                      </td>
                      <td style={s.atkTd}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <div
                            style={{
                              flex: 1,
                              height: 8,
                              background: "var(--bg)",
                              borderRadius: 4,
                              overflow: "hidden",
                            }}
                          >
                            <div
                              style={{
                                height: "100%",
                                borderRadius: 4,
                                width: `${pct}%`,
                                background: color,
                                transition: "width 0.6s ease",
                              }}
                            />
                          </div>
                          <span
                            style={{
                              fontFamily: "var(--mono)",
                              fontSize: 10,
                              color,
                              fontWeight: 600,
                              minWidth: 32,
                              textAlign: "right",
                            }}
                          >
                            {pct}%
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
