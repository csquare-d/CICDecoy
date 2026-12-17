import { useEffect, useRef, useCallback, useState } from "react";
import TerminalReplay from "./TerminalReplay";
import KillChainTimeline from "./KillChainTimeline";
import SeverityBadge from "./SeverityBadge";
import { formatDuration } from "../utils";
import { fetchSessionKillChain, fetchSessionTriage, updateSessionTriage } from "../api/client";

/**
 * SessionDrawer -- slide-out panel from the right showing session detail
 * with tabbed content: Replay, Kill Chain, and Triage.
 *
 * Props:
 *   open        -- boolean, whether the drawer is visible
 *   session     -- session summary object (from session list row)
 *   replayData  -- replay payload from /api/sessions/{id}/replay
 *   loading     -- boolean, true while replay is being fetched
 *   onClose     -- callback to close the drawer
 */

const TABS = ["Replay", "Kill Chain", "Triage"];

const sty = {
  overlay: (open) => ({
    position: "fixed",
    inset: 0,
    zIndex: 900,
    background: "rgba(0, 0, 0, 0.5)",
    opacity: open ? 1 : 0,
    pointerEvents: open ? "auto" : "none",
    transition: "opacity 0.25s ease",
  }),
  drawer: (open) => ({
    position: "fixed",
    top: 0,
    right: 0,
    bottom: 0,
    width: "min(600px, 90vw)",
    zIndex: 901,
    background: "var(--bg-surface)",
    borderLeft: "1px solid var(--border)",
    boxShadow: "var(--panel-shadow-lg)",
    transform: open ? "translateX(0)" : "translateX(100%)",
    transition: "transform 0.3s ease",
    display: "flex",
    flexDirection: "column",
    overflow: "hidden",
  }),
  header: {
    padding: "16px 20px 0",
    borderBottom: "1px solid var(--border)",
    background: "var(--bg-panel)",
    flexShrink: 0,
    position: "relative",
  },
  closeBtn: {
    position: "absolute",
    top: 12,
    right: 16,
    background: "none",
    border: "none",
    color: "var(--text-dim)",
    fontFamily: "var(--mono)",
    fontSize: 16,
    cursor: "pointer",
    padding: 4,
    lineHeight: 1,
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
  },
  metaGrid: {
    display: "grid",
    gridTemplateColumns: "1fr 1fr",
    gap: "6px 20px",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
    marginBottom: 12,
  },
  metaLabel: {
    color: "var(--text-muted)",
    fontSize: 10,
    textTransform: "uppercase",
    letterSpacing: "0.05em",
  },
  metaVal: {
    color: "var(--text)",
    fontWeight: 500,
  },
  tabBar: {
    display: "flex",
    gap: 0,
  },
  tab: (active) => ({
    fontFamily: "var(--mono)",
    fontSize: 11,
    fontWeight: active ? 600 : 400,
    color: active ? "var(--text-bright)" : "var(--text-dim)",
    background: "none",
    border: "none",
    borderBottom: active ? "2px solid var(--accent)" : "2px solid transparent",
    padding: "8px 16px",
    cursor: "pointer",
    letterSpacing: "0.3px",
  }),
  body: {
    flex: 1,
    overflow: "hidden",
    display: "flex",
    flexDirection: "column",
    minHeight: 0,
  },
  loading: {
    padding: "60px 20px",
    textAlign: "center",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
  },
  triageSection: {
    padding: 20,
    fontFamily: "var(--mono)",
    fontSize: 12,
    color: "var(--text)",
    overflowY: "auto",
  },
  triageStatus: {
    display: "flex",
    alignItems: "center",
    gap: 10,
    marginBottom: 20,
  },
  triageLabel: {
    fontSize: 10,
    textTransform: "uppercase",
    letterSpacing: "0.8px",
    color: "var(--text-dim)",
  },
  triageValue: (color) => ({
    fontSize: 12,
    fontWeight: 600,
    color,
    textTransform: "capitalize",
  }),
  triageBtnRow: {
    display: "flex",
    gap: 8,
    flexWrap: "wrap",
    marginBottom: 16,
  },
  triageBtn: (active) => ({
    fontFamily: "var(--mono)",
    fontSize: 10,
    fontWeight: active ? 600 : 400,
    padding: "6px 14px",
    borderRadius: 4,
    border: active ? "1px solid var(--accent)" : "1px solid var(--border)",
    background: active ? "rgba(88,166,255,0.1)" : "transparent",
    color: active ? "var(--accent)" : "var(--text-dim)",
    cursor: "pointer",
    textTransform: "capitalize",
  }),
  triageNote: {
    fontSize: 10,
    color: "var(--text-muted)",
    marginTop: 8,
  },
  killChainWrap: {
    padding: 20,
    overflowY: "auto",
    flex: 1,
  },
  kcPhaseCard: {
    marginBottom: 16,
    padding: "12px 14px",
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 6,
  },
  kcPhaseName: {
    fontFamily: "var(--mono)",
    fontSize: 11,
    fontWeight: 600,
    color: "var(--text-bright)",
    textTransform: "uppercase",
    letterSpacing: "0.5px",
    marginBottom: 6,
  },
  kcPhaseMeta: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-dim)",
  },
};

const TRIAGE_OPTIONS = ["pending", "investigating", "escalated", "resolved", "false_positive"];

function triageColor(status) {
  if (status === "escalated") return "var(--red)";
  if (status === "investigating") return "var(--amber)";
  if (status === "resolved") return "var(--green)";
  if (status === "false_positive") return "var(--text-muted)";
  return "var(--text-muted)";
}

function KillChainTab({ sessionId }) {
  const [data, setData] = useState(null);
  const [events, setEvents] = useState(null);
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!sessionId) return;
    let cancelled = false;
    setLoading(true);
    setError(false);
    Promise.all([
      fetchSessionKillChain(sessionId).catch(() => null),
      fetch(`/api/sessions/${sessionId}/events?limit=200`, {
        headers: { "X-API-Key": localStorage.getItem("cicdecoy-api-key") || "" },
      })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
    ])
      .then(([kc, ev]) => {
        if (!cancelled) {
          setData(kc);
          setEvents(ev?.events || null);
        }
      })
      .catch(() => {
        if (!cancelled) setError(true);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [sessionId]);

  if (loading) return <div style={sty.loading}>Loading kill chain data...</div>;
  if (error) return <div style={sty.loading}>Failed to load kill chain data</div>;

  const phases = data?.phases || [];
  if (phases.length === 0) {
    return <div style={sty.loading}>No kill chain phases detected for this session</div>;
  }

  return (
    <div style={sty.killChainWrap}>
      <KillChainTimeline phases={phases} events={events} sessionId={sessionId} />
      {phases.map((phase, i) => (
        <div key={i} style={sty.kcPhaseCard}>
          <div style={sty.kcPhaseName}>{phase.phase || phase.name || `Phase ${i + 1}`}</div>
          <div style={sty.kcPhaseMeta}>
            {phase.technique_id && <span>{phase.technique_id} </span>}
            {phase.technique_name && <span>-- {phase.technique_name} </span>}
            {phase.timestamp && <span> @ {new Date(phase.timestamp).toLocaleTimeString()}</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

function TriageTab({ sessionId, currentStatus }) {
  const [status, setStatus] = useState(currentStatus || "pending");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!sessionId) return;
    let cancelled = false;
    fetchSessionTriage(sessionId)
      .then((d) => {
        if (!cancelled) {
          setStatus(d?.triage_status || currentStatus || "pending");
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [sessionId, currentStatus]);

  const handleUpdate = async (newStatus) => {
    setSaving(true);
    try {
      await updateSessionTriage(sessionId, { triage_status: newStatus });
      setStatus(newStatus);
    } catch (err) {
      console.warn("Triage update failed:", err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div style={sty.triageSection}>
      <div style={sty.triageStatus}>
        <span style={sty.triageLabel}>Current status:</span>
        <span style={sty.triageValue(triageColor(status))}>{status}</span>
      </div>
      <div style={sty.triageLabel}>Update triage status</div>
      <div style={{ ...sty.triageBtnRow, marginTop: 8 }}>
        {TRIAGE_OPTIONS.map((opt) => (
          <button
            key={opt}
            style={sty.triageBtn(status === opt)}
            onClick={() => handleUpdate(opt)}
            disabled={saving}
          >
            {opt.replace("_", " ")}
          </button>
        ))}
      </div>
      {saving && <div style={sty.triageNote}>Saving...</div>}
    </div>
  );
}

export default function SessionDrawer({ open, session, replayData, loading, onClose }) {
  const drawerRef = useRef(null);
  const closeBtnRef = useRef(null);
  const [activeTab, setActiveTab] = useState("Replay");

  // Reset tab when session changes
  useEffect(() => {
    setActiveTab("Replay");
  }, [session?.session_id]);

  // ESC to close
  useEffect(() => {
    if (!open) return;
    const handler = (e) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", handler);
    return () => document.removeEventListener("keydown", handler);
  }, [open, onClose]);

  // Focus trap
  const handleTab = useCallback(
    (e) => {
      if (!open || e.key !== "Tab") return;
      const drawer = drawerRef.current;
      if (!drawer) return;
      const focusable = drawer.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey) {
        if (document.activeElement === first) {
          e.preventDefault();
          last.focus();
        }
      } else {
        if (document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    },
    [open],
  );

  useEffect(() => {
    if (!open) return;
    document.addEventListener("keydown", handleTab);
    const timer = setTimeout(() => {
      if (closeBtnRef.current) closeBtnRef.current.focus();
    }, 50);
    return () => {
      document.removeEventListener("keydown", handleTab);
      clearTimeout(timer);
    };
  }, [open, handleTab]);

  // Prevent body scroll while drawer is open
  useEffect(() => {
    if (open) {
      document.body.style.overflow = "hidden";
    } else {
      document.body.style.overflow = "";
    }
    return () => {
      document.body.style.overflow = "";
    };
  }, [open]);

  const triageLabel = session?.triage_status || "pending";
  const _tColor = triageColor(triageLabel);

  return (
    <>
      {/* Overlay */}
      <div style={sty.overlay(open)} onClick={onClose} aria-hidden={!open} />

      {/* Drawer panel */}
      <div
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-label="Session detail"
        style={sty.drawer(open)}
      >
        {session && (
          <>
            {/* Header */}
            <div style={sty.header}>
              {/* Close button: plain X, top-right */}
              <button
                ref={closeBtnRef}
                style={sty.closeBtn}
                onClick={onClose}
                aria-label="Close drawer"
                onMouseOver={(e) => {
                  e.currentTarget.style.color = "var(--text-bright)";
                }}
                onMouseOut={(e) => {
                  e.currentTarget.style.color = "var(--text-dim)";
                }}
              >
                X
              </button>

              {/* 2-column metadata grid */}
              <div style={sty.metaGrid}>
                <div>
                  <div style={sty.metaLabel}>Session ID</div>
                  <div style={sty.metaVal}>{session.session_id || "--"}</div>
                </div>
                <div>
                  <div style={sty.metaLabel}>Decoy</div>
                  <div style={sty.metaVal}>{session.decoy_name || "--"}</div>
                </div>
                <div>
                  <div style={sty.metaLabel}>Source IP</div>
                  <div style={sty.metaVal}>{session.source_ip || "--"}</div>
                </div>
                <div>
                  <div style={sty.metaLabel}>Severity</div>
                  <div>
                    <SeverityBadge severity={session.max_severity} />
                  </div>
                </div>
                <div>
                  <div style={sty.metaLabel}>Duration</div>
                  <div style={sty.metaVal}>{formatDuration(session.duration_seconds)}</div>
                </div>
                <div>
                  <div style={sty.metaLabel}>Commands</div>
                  <div style={sty.metaVal}>{session.command_count ?? "--"}</div>
                </div>
              </div>

              {/* Tab bar: underline style */}
              <div style={sty.tabBar}>
                {TABS.map((tab) => (
                  <button
                    key={tab}
                    style={sty.tab(activeTab === tab)}
                    onClick={() => setActiveTab(tab)}
                    onMouseOver={(e) => {
                      if (activeTab !== tab) e.currentTarget.style.color = "var(--text)";
                    }}
                    onMouseOut={(e) => {
                      if (activeTab !== tab) e.currentTarget.style.color = "var(--text-dim)";
                    }}
                  >
                    {tab}
                  </button>
                ))}
              </div>
            </div>

            {/* Body: tabbed content */}
            <div style={sty.body}>
              {activeTab === "Replay" && (
                <>
                  {loading ? (
                    <div style={sty.loading}>Loading session replay...</div>
                  ) : replayData ? (
                    <TerminalReplay data={replayData} onClose={onClose} />
                  ) : (
                    <div style={sty.loading}>Failed to load replay data</div>
                  )}
                </>
              )}
              {activeTab === "Kill Chain" && <KillChainTab sessionId={session.session_id} />}
              {activeTab === "Triage" && (
                <TriageTab sessionId={session.session_id} currentStatus={session.triage_status} />
              )}
            </div>
          </>
        )}
      </div>
    </>
  );
}
