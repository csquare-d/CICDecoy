import { useState, useCallback, useEffect } from "react";
import StatCard from "../components/StatCard";
import { SkeletonCard, SkeletonTable } from "../components/Skeleton";
import { fetchHoneytokenEvents } from "../api/client";

/**
 * Honeytokens page -- card-based layout with summary stats,
 * token cards, and expandable trigger history.
 */

function timeAgo(iso) {
  if (!iso) return "--";
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function formatTimestamp(iso) {
  if (!iso) return "--";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

const TYPE_LABELS = {
  "aws-key": "AWS",
  "ssh-key": "SSH",
  "api-key": "API",
  "api-token": "API",
  "env-var": "ENV",
  "database-cred": "DB",
  kubeconfig: "K8S",
  file: "FILE",
};

const TYPE_COLORS = {
  "aws-key": "#FF9900",
  "ssh-key": "#22C55E",
  "env-var": "#8B5CF6",
  "database-cred": "#3B82F6",
  "api-token": "#F59E0B",
  "api-key": "#F59E0B",
  kubeconfig: "#06B6D4",
  file: "#6B7280",
};

const SEVERITY_COLORS = {
  critical: "var(--red)",
  high: "var(--orange)",
  medium: "var(--amber)",
  low: "var(--text-muted)",
  info: "var(--text-dim)",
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
  sectionTitle: {
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.06em",
    color: "var(--text-dim)",
    textTransform: "uppercase",
    marginBottom: 10,
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
  },
  cardList: {
    display: "flex",
    flexDirection: "column",
    gap: 8,
  },
  tokenCard: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: "var(--panel-radius)",
    overflow: "hidden",
  },
  tokenCardHeader: {
    padding: "14px 18px",
    cursor: "pointer",
  },
  tokenTopRow: {
    display: "flex",
    alignItems: "center",
    gap: 8,
    flexWrap: "wrap",
  },
  tokenName: {
    fontSize: 13,
    fontWeight: 500,
    color: "var(--text-bright)",
    lineHeight: 1.2,
  },
  typeBadge: (color) => ({
    display: "inline-block",
    padding: "2px 6px",
    borderRadius: 3,
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.05em",
    background: `${color}1A`,
    color,
    textTransform: "uppercase",
    fontFamily: "var(--mono)",
    lineHeight: 1.4,
  }),
  tokenPath: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
    marginTop: 4,
  },
  tokenBottomRow: {
    display: "flex",
    gap: 16,
    flexWrap: "wrap",
    alignItems: "center",
    marginTop: 6,
  },
  metaItem: {
    fontSize: 11,
    color: "var(--text-dim)",
    display: "flex",
    alignItems: "center",
    gap: 4,
  },
  statusDot: (triggered) => ({
    width: 6,
    height: 6,
    borderRadius: "50%",
    background: triggered ? "var(--red)" : "var(--green)",
    flexShrink: 0,
  }),
  statusText: (triggered) => ({
    fontSize: 11,
    color: triggered ? "var(--red)" : "var(--green)",
  }),
  metaLabel: {
    color: "var(--text-dim)",
    fontSize: 11,
  },
  metaValue: {
    color: "var(--text-muted)",
    fontFamily: "var(--mono)",
    fontSize: 11,
  },
  expandedSection: {
    borderTop: "1px solid var(--border)",
    padding: "14px 18px",
  },
  triggerTable: {
    width: "100%",
    borderCollapse: "collapse",
    fontSize: 11,
  },
  th: {
    textAlign: "left",
    padding: "6px 10px",
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.05em",
    color: "var(--text-dim)",
    textTransform: "uppercase",
    borderBottom: "1px solid var(--border)",
    background: "var(--bg-row)",
  },
  td: {
    padding: "6px 10px",
    borderBottom: "1px solid var(--border)",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text)",
  },
  tdDim: {
    padding: "6px 10px",
    borderBottom: "1px solid var(--border)",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
  },
  severityCell: (sev) => ({
    padding: "6px 10px",
    borderBottom: "1px solid var(--border)",
    fontFamily: "var(--mono)",
    fontSize: 11,
    fontWeight: 600,
    color: SEVERITY_COLORS[sev] || "var(--text-muted)",
    textTransform: "uppercase",
  }),
  loading: {
    padding: "20px 18px",
    textAlign: "center",
    color: "var(--text-dim)",
    fontSize: 11,
  },
  emptyState: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: "var(--panel-radius)",
    padding: "48px 24px",
    textAlign: "center",
  },
  emptyTitle: {
    fontSize: 14,
    fontWeight: 600,
    color: "var(--text)",
    marginBottom: 8,
  },
  emptyDesc: {
    fontSize: 12,
    color: "var(--text-dim)",
    lineHeight: 1.6,
    maxWidth: 420,
    margin: "0 auto",
  },
  emptyCode: {
    display: "inline-block",
    background: "var(--bg-row)",
    border: "1px solid var(--border)",
    borderRadius: 4,
    padding: "8px 14px",
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text)",
    marginTop: 14,
    textAlign: "left",
    lineHeight: 1.7,
  },
};

export default function Honeytokens({ honeytokens: honeytokensData, stats: _stats }) {
  const [expandedToken, setExpandedToken] = useState(null);
  const [tokenEvents, setTokenEvents] = useState(null);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsCache, setEventsCache] = useState({});

  const tokens = honeytokensData?.honeytokens || [];

  const totalTokens = tokens.length;
  const triggeredTokens = tokens.filter((t) => (t.trigger_count || 0) > 0).length;
  const untriggeredTokens = totalTokens - triggeredTokens;
  const coveragePct = totalTokens > 0 ? Math.round((triggeredTokens / totalTokens) * 100) : 0;

  const toggleTokenDetail = useCallback(
    async (tokenName) => {
      if (tokenName === expandedToken) {
        setExpandedToken(null);
        setTokenEvents(null);
        return;
      }
      setExpandedToken(tokenName);
      if (eventsCache[tokenName]) {
        setTokenEvents(eventsCache[tokenName]);
        return;
      }
      setEventsLoading(true);
      setTokenEvents(null);
      try {
        const data = await fetchHoneytokenEvents(tokenName);
        setTokenEvents(data);
        setEventsCache((prev) => ({ ...prev, [tokenName]: data }));
      } catch (err) {
        console.warn("Honeytoken events fetch failed:", err);
        setTokenEvents(null);
      } finally {
        setEventsLoading(false);
      }
    },
    [expandedToken, eventsCache],
  );

  useEffect(() => {
    const handler = (e) => {
      if (e.key === "Escape" && expandedToken) {
        setExpandedToken(null);
        setTokenEvents(null);
      }
    };
    document.addEventListener("keydown", handler);
    return () => document.removeEventListener("keydown", handler);
  }, [expandedToken]);

  if (honeytokensData === null) {
    return (
      <div style={styles.page}>
        <div style={styles.statsRow}>
          <SkeletonCard />
          <SkeletonCard />
          <SkeletonCard />
          <SkeletonCard />
        </div>
        <SkeletonTable rows={5} />
      </div>
    );
  }

  if (tokens.length === 0) {
    return (
      <div style={styles.page}>
        <div style={styles.statsRow}>
          <StatCard label="Total Tokens" value={0} />
          <StatCard label="Triggered" value={0} />
          <StatCard label="Untriggered" value={0} />
          <StatCard label="Coverage" value="0%" />
        </div>
        <div style={styles.emptyState} role="status" aria-label="No honeytokens configured">
          <div style={styles.emptyTitle}>No honeytokens configured</div>
          <div style={styles.emptyDesc}>
            Honeytokens act as tripwires inside your decoys. When an attacker accesses a planted
            credential, you get an immediate alert with source details.
          </div>
          <div style={styles.emptyCode}>
            {"spec.filesystem.honeytokens:"}
            <br />
            {"  - name: aws-creds"}
            <br />
            {"    type: aws-key"}
            <br />
            {"    path: /home/admin/.aws/credentials"}
          </div>
        </div>
      </div>
    );
  }

  const events = tokenEvents?.events || [];

  return (
    <div style={styles.page}>
      <div style={styles.statsRow} role="region" aria-label="Honeytoken statistics">
        <StatCard label="Total Tokens" value={totalTokens} />
        <StatCard label="Triggered" value={triggeredTokens} />
        <StatCard label="Untriggered" value={untriggeredTokens} />
        <StatCard label="Coverage" value={`${coveragePct}%`} sub="tokens triggered" />
      </div>

      <div style={styles.sectionTitle}>
        <span>HONEYTOKENS</span>
        <span style={{ color: "var(--text-muted)", fontWeight: 400 }}>
          {tokens.length} configured
        </span>
      </div>

      <div style={styles.cardList} role="list" aria-label="Honeytoken list">
        {tokens.map((token) => {
          const typeColor = TYPE_COLORS[token.token_type] || "#6B7280";
          const typeLabel =
            TYPE_LABELS[token.token_type] || token.token_type?.toUpperCase() || "--";
          const isTriggered = (token.trigger_count || 0) > 0;
          const isExpanded = expandedToken === token.token_name;

          return (
            <div
              key={token.token_name}
              style={styles.tokenCard}
              role="listitem"
              aria-expanded={isExpanded}
            >
              <div
                style={styles.tokenCardHeader}
                onClick={() => toggleTokenDetail(token.token_name)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    toggleTokenDetail(token.token_name);
                  }
                }}
                tabIndex={0}
                role="button"
                aria-label={`${token.token_name}, ${token.token_type}, ${isTriggered ? "triggered" : "active"}`}
              >
                {/* Top row: name + type badge */}
                <div style={styles.tokenTopRow}>
                  <span style={styles.tokenName}>{token.token_name}</span>
                  <span style={styles.typeBadge(typeColor)}>{typeLabel}</span>
                </div>

                {/* Middle: file path */}
                <div style={styles.tokenPath} title={token.path}>
                  {token.path}
                </div>

                {/* Bottom row: decoy, status, triggers, last trigger */}
                <div style={styles.tokenBottomRow}>
                  {token.decoy_name && (
                    <span style={styles.metaItem}>
                      <span style={styles.metaValue}>{token.decoy_name}</span>
                    </span>
                  )}
                  <span style={styles.metaItem}>
                    <span style={styles.statusDot(isTriggered)} />
                    <span style={styles.statusText(isTriggered)}>
                      {isTriggered ? "Triggered" : "Active"}
                    </span>
                  </span>
                  <span style={styles.metaItem}>
                    <span style={styles.metaLabel}>Triggers:</span>
                    <span style={styles.metaValue}>{token.trigger_count || 0}</span>
                  </span>
                  <span style={styles.metaItem}>
                    <span style={styles.metaLabel}>Last:</span>
                    <span style={styles.metaValue}>{timeAgo(token.last_triggered)}</span>
                  </span>
                </div>
              </div>

              {/* Expanded trigger history */}
              {isExpanded && (
                <div style={styles.expandedSection} role="region" aria-label="Trigger history">
                  <div style={styles.sectionTitle}>
                    <span>TRIGGER HISTORY</span>
                    <span style={{ color: "var(--text-muted)", fontWeight: 400 }}>
                      {eventsLoading ? "loading..." : `${events.length} events`}
                    </span>
                  </div>

                  {eventsLoading ? (
                    <div style={styles.loading}>Loading trigger events...</div>
                  ) : events.length === 0 ? (
                    <div style={styles.loading}>No trigger events recorded</div>
                  ) : (
                    <div style={{ maxHeight: 280, overflowY: "auto" }}>
                      <table style={styles.triggerTable}>
                        <thead>
                          <tr>
                            <th style={styles.th}>IP</th>
                            <th style={styles.th}>Time</th>
                            <th style={styles.th}>Access Vector</th>
                            <th style={styles.th}>Severity</th>
                          </tr>
                        </thead>
                        <tbody>
                          {events.map((evt) => (
                            <tr key={evt.event_id}>
                              <td style={styles.td}>{evt.source_ip || "--"}</td>
                              <td style={styles.tdDim} title={formatTimestamp(evt.timestamp)}>
                                {timeAgo(evt.timestamp)}
                              </td>
                              <td style={styles.tdDim}>
                                {evt.data?.access_vector || evt.data?.access_type || "--"}
                              </td>
                              <td style={styles.severityCell(evt.severity)}>
                                {evt.severity || "--"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
