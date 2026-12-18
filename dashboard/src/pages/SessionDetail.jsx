import { useState, useEffect, useCallback, useMemo } from "react";
import { useParams, Link } from "react-router-dom";
import TerminalReplay from "../components/TerminalReplay";
import KillChainTimeline from "../components/KillChainTimeline";
import SeverityBadge from "../components/SeverityBadge";
import { SkeletonTable } from "../components/Skeleton";
import { formatDuration } from "../utils";
import {
  fetchSessionEvents,
  fetchSessionReplay,
  fetchSessionKillChain,
  fetchSessionTriage,
  updateSessionTriage,
} from "../api/client";

/**
 * SessionDetail -- full-page session detail view at /sessions/:id.
 *
 * Shows session header, terminal replay, kill chain timeline, and triage form.
 *
 * Props:
 *   sessions -- { sessions: [] } from parent (used to find session metadata)
 */

const TRIAGE_OPTIONS = ["pending", "investigating", "escalated", "resolved", "false_positive"];

const sty = {
  page: {
    animation: "fadeIn 0.3s ease",
    flex: 1,
    display: "flex",
    flexDirection: "column",
    gap: 16,
  },
  backLink: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
    textDecoration: "none",
    display: "inline-flex",
    alignItems: "center",
    gap: 6,
    marginBottom: 4,
    transition: "color 0.15s",
  },
  header: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "flex-start",
    padding: "16px 20px",
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
  },
  headerLeft: { flex: 1, minWidth: 0 },
  titleRow: {
    display: "flex",
    alignItems: "center",
    gap: 10,
    marginBottom: 10,
    flexWrap: "wrap",
  },
  sessionId: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-muted)",
    background: "var(--bg)",
    padding: "2px 8px",
    borderRadius: 4,
    letterSpacing: "0.5px",
    wordBreak: "break-all",
  },
  decoyName: {
    fontSize: 14,
    fontWeight: 700,
    color: "var(--text-bright)",
  },
  metaGrid: {
    display: "flex",
    gap: 16,
    flexWrap: "wrap",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
  },
  metaVal: {
    color: "var(--text)",
    fontWeight: 500,
  },
  section: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    overflow: "hidden",
  },
  sectionTitle: {
    fontSize: 11,
    fontWeight: 700,
    letterSpacing: "0.1em",
    color: "var(--text-bright)",
    textTransform: "uppercase",
    padding: "14px 20px 12px",
    borderBottom: "1px solid var(--border)",
  },
  sectionBody: {
    padding: "16px 20px",
  },
  replayWrap: {
    minHeight: 200,
    maxHeight: 500,
    overflow: "hidden",
  },
  kcWrap: {
    padding: "14px 20px",
  },
  triageForm: {
    display: "flex",
    gap: 10,
    alignItems: "center",
    flexWrap: "wrap",
  },
  triageSelect: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    padding: "6px 10px",
    borderRadius: 4,
    border: "1px solid var(--border)",
    background: "var(--bg)",
    color: "var(--text)",
    cursor: "pointer",
  },
  triageBtn: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    fontWeight: 600,
    padding: "6px 14px",
    borderRadius: 4,
    border: "1px solid var(--border-light)",
    background: "var(--bg)",
    color: "var(--text)",
    cursor: "pointer",
    transition: "all 0.15s",
    textTransform: "uppercase",
    letterSpacing: "0.5px",
  },
  triageStatus: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-muted)",
    marginLeft: 8,
  },
  triageCurrent: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
    marginBottom: 10,
  },
  loading: {
    padding: "40px 20px",
    textAlign: "center",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
  },
  eventsTable: {
    width: "100%",
    borderCollapse: "collapse",
    fontSize: 11,
  },
  evTh: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    textTransform: "uppercase",
    letterSpacing: "0.8px",
    color: "var(--text-dim)",
    textAlign: "left",
    padding: "8px 10px",
    borderBottom: "1px solid var(--border)",
    position: "sticky",
    top: 0,
    background: "var(--bg-panel)",
    zIndex: 1,
  },
  evTd: {
    padding: "7px 10px",
    borderBottom: "1px solid rgba(28,28,30,0.3)",
    verticalAlign: "middle",
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-dim)",
  },
};

export default function SessionDetail({ sessions: sessionsData }) {
  const { id } = useParams();
  const [events, setEvents] = useState(null);
  const [replayData, setReplayData] = useState(null);
  const [killChain, setKillChain] = useState(null);
  const [triage, setTriage] = useState(null);
  const [triageValue, setTriageValue] = useState("");
  const [triageSaving, setTriageSaving] = useState(false);
  const [triageMsg, setTriageMsg] = useState("");

  // Find session metadata from parent data
  const session = useMemo(() => {
    const list = sessionsData?.sessions || [];
    return list.find((s) => s.session_id === id) || null;
  }, [sessionsData, id]);

  // Fetch all session detail data
  useEffect(() => {
    if (!id) return;
    let cancelled = false;

    async function load() {
      try {
        const [evData, rpData, kcData, trData] = await Promise.allSettled([
          fetchSessionEvents(id),
          fetchSessionReplay(id),
          fetchSessionKillChain(id),
          fetchSessionTriage(id),
        ]);
        if (cancelled) return;
        if (evData.status === "fulfilled") setEvents(evData.value);
        if (rpData.status === "fulfilled") setReplayData(rpData.value);
        if (kcData.status === "fulfilled") setKillChain(kcData.value);
        if (trData.status === "fulfilled") {
          setTriage(trData.value);
          setTriageValue(trData.value?.status || "pending");
        }
      } catch (err) {
        console.warn("SessionDetail fetch error:", err);
      }
    }

    load();
    return () => {
      cancelled = true;
    };
  }, [id]);

  const handleTriageUpdate = useCallback(async () => {
    if (!id || triageSaving) return;
    setTriageSaving(true);
    setTriageMsg("");
    try {
      const result = await updateSessionTriage(id, { status: triageValue });
      setTriage(result);
      setTriageMsg("Updated");
      setTimeout(() => setTriageMsg(""), 2000);
    } catch (err) {
      setTriageMsg("Failed to update");
      console.warn("Triage update failed:", err);
    } finally {
      setTriageSaving(false);
    }
  }, [id, triageValue, triageSaving]);

  const eventsList = events?.events || [];
  const phases = killChain?.phases || [];

  return (
    <div style={sty.page}>
      {/* Back link */}
      <Link
        to="/sessions"
        style={sty.backLink}
        onMouseOver={(e) => {
          e.currentTarget.style.color = "var(--text)";
        }}
        onMouseOut={(e) => {
          e.currentTarget.style.color = "var(--text-dim)";
        }}
      >
        &larr; Back to Sessions
      </Link>

      {/* Header */}
      <div style={sty.header}>
        <div style={sty.headerLeft}>
          <div style={sty.titleRow}>
            <span style={sty.decoyName}>{session?.decoy_name || "--"}</span>
            <span style={sty.sessionId}>{id}</span>
            <SeverityBadge severity={session?.max_severity} />
          </div>
          <div style={sty.metaGrid}>
            <span>
              IP <span style={sty.metaVal}>{session?.source_ip || "--"}</span>
            </span>
            <span>
              Duration <span style={sty.metaVal}>{formatDuration(session?.duration_seconds)}</span>
            </span>
            <span>
              Commands <span style={sty.metaVal}>{session?.command_count ?? "--"}</span>
            </span>
            <span>
              Triage{" "}
              <span style={{ color: "var(--text-muted)", fontWeight: 500 }}>
                {triage?.status || session?.triage_status || "pending"}
              </span>
            </span>
          </div>
        </div>
      </div>

      {/* Terminal Replay */}
      <div style={sty.section}>
        <div style={sty.sectionTitle}>Terminal Replay</div>
        <div style={sty.replayWrap}>
          {replayData === null ? (
            <div style={sty.loading}>Loading session replay...</div>
          ) : replayData ? (
            <TerminalReplay data={replayData} />
          ) : (
            <div style={sty.loading}>No replay data available</div>
          )}
        </div>
      </div>

      {/* Kill Chain Timeline */}
      {phases.length > 0 && (
        <div style={sty.section}>
          <div style={sty.sectionTitle}>Kill Chain Timeline</div>
          <div style={sty.kcWrap}>
            <KillChainTimeline phases={phases} />
          </div>
        </div>
      )}

      {/* Triage */}
      <div style={sty.section}>
        <div style={sty.sectionTitle}>Triage</div>
        <div style={sty.sectionBody}>
          <div style={sty.triageCurrent}>
            Current status: <strong>{triage?.status || session?.triage_status || "pending"}</strong>
          </div>
          <div style={sty.triageForm}>
            <select
              style={sty.triageSelect}
              value={triageValue}
              onChange={(e) => setTriageValue(e.target.value)}
            >
              {TRIAGE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt.replace(/_/g, " ")}
                </option>
              ))}
            </select>
            <button
              style={sty.triageBtn}
              onClick={handleTriageUpdate}
              disabled={triageSaving}
              onMouseOver={(e) => {
                e.currentTarget.style.borderColor = "var(--text-dim)";
              }}
              onMouseOut={(e) => {
                e.currentTarget.style.borderColor = "var(--border-light)";
              }}
            >
              {triageSaving ? "Saving..." : "Update"}
            </button>
            {triageMsg && <span style={sty.triageStatus}>{triageMsg}</span>}
          </div>
        </div>
      </div>

      {/* Session Events */}
      <div style={sty.section}>
        <div style={sty.sectionTitle}>
          Events{eventsList.length > 0 ? ` (${eventsList.length})` : ""}
        </div>
        <div style={{ maxHeight: 400, overflowY: "auto" }}>
          {events === null ? (
            <SkeletonTable rows={5} />
          ) : eventsList.length === 0 ? (
            <div style={sty.loading}>No events recorded</div>
          ) : (
            <table style={sty.eventsTable}>
              <thead>
                <tr>
                  <th style={sty.evTh}>Time</th>
                  <th style={sty.evTh}>Type</th>
                  <th style={sty.evTh}>Severity</th>
                  <th style={sty.evTh}>Detail</th>
                </tr>
              </thead>
              <tbody>
                {eventsList.map((ev, i) => (
                  <tr key={i}>
                    <td style={sty.evTd}>{ev.timestamp || "--"}</td>
                    <td style={sty.evTd}>{ev.event_type || "--"}</td>
                    <td style={sty.evTd}>
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td
                      style={{
                        ...sty.evTd,
                        maxWidth: 300,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {ev.command || ev.detail || ev.message || "--"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
