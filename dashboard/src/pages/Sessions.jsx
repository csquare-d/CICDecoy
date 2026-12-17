import { useState, useCallback, useEffect, useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import SessionList from "../components/SessionList";
import SessionDrawer from "../components/SessionDrawer";
import { SkeletonTable } from "../components/Skeleton";
import { fetchSessionReplay } from "../api/client";
import { formatDuration, downloadCSV } from "../utils";

/**
 * Sessions page.
 *
 * Full-width table with inline-expand replay. Includes severity filter pills,
 * clickable column headers for sorting, and URL-persisted filter/search state.
 *
 * URL params:
 *   ?q=<term>           -- search filter
 *   ?severity=<level>   -- severity filter
 *   ?sort=<key>         -- sort column
 *   ?dir=asc|desc       -- sort direction
 *
 * Props:
 *   sessions -- { sessions: [] } from /api/sessions (polled)
 *   refresh  -- callback to re-fetch session list
 */

const SEVERITIES = ["all", "critical", "high", "medium", "low", "info"];

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const s = {
  page: {
    animation: "fadeIn 0.3s ease",
    flex: 1,
    display: "flex",
    flexDirection: "column",
  },
  header: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 14,
  },
  titleGroup: {
    display: "flex",
    alignItems: "baseline",
    gap: 10,
  },
  title: {
    fontSize: 13,
    fontWeight: 700,
    letterSpacing: "0.08em",
    color: "var(--text-bright)",
    textTransform: "uppercase",
  },
  count: {
    fontSize: 11,
    color: "var(--text-muted)",
    fontFamily: "var(--mono)",
  },
  filterBar: {
    display: "flex",
    gap: 6,
    marginBottom: 14,
    flexWrap: "wrap",
    alignItems: "center",
  },
  filterLabel: {
    fontSize: 10,
    color: "var(--text-dim)",
    textTransform: "uppercase",
    letterSpacing: "0.8px",
    marginRight: 4,
    fontFamily: "var(--mono)",
  },
  pill: (active) => ({
    fontFamily: "var(--mono)",
    fontSize: 11,
    fontWeight: active ? 600 : 400,
    padding: "4px 10px",
    borderRadius: 4,
    border: active ? "1px solid transparent" : "1px solid var(--border)",
    background: active ? "var(--accent)" : "transparent",
    color: active ? "#fff" : "var(--text-dim)",
    cursor: "pointer",
    textTransform: "capitalize",
    letterSpacing: "0.3px",
  }),
  panel: {
    flex: 1,
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: 8,
    overflow: "hidden",
    display: "flex",
    flexDirection: "column",
    minHeight: 0,
  },
  listBody: { flex: 1, overflowY: "auto" },
  loading: {
    padding: "40px 20px",
    textAlign: "center",
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text-dim)",
  },
  searchBadge: {
    display: "inline-flex",
    alignItems: "center",
    gap: 8,
    fontFamily: "var(--mono)",
    fontSize: 11,
    color: "var(--text)",
    background: "var(--blue-dim)",
    border: "1px solid var(--accent)",
    borderRadius: 4,
    padding: "4px 10px",
    marginBottom: 10,
  },
  searchClear: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    fontWeight: 600,
    color: "var(--text-dim)",
    background: "none",
    border: "none",
    cursor: "pointer",
    padding: "0 2px",
    lineHeight: 1,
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
};

function compareSessions(a, b, key, dir) {
  let va = a[key];
  let vb = b[key];
  if (key === "max_severity") {
    va = SEV_ORDER[va] ?? 5;
    vb = SEV_ORDER[vb] ?? 5;
  }
  if (va == null) va = "";
  if (vb == null) vb = "";
  if (typeof va === "number" && typeof vb === "number") {
    return dir === "asc" ? va - vb : vb - va;
  }
  const sa = String(va).toLowerCase();
  const sb = String(vb).toLowerCase();
  if (sa < sb) return dir === "asc" ? -1 : 1;
  if (sa > sb) return dir === "asc" ? 1 : -1;
  return 0;
}

function matchesSearch(session, term) {
  const lower = term.toLowerCase();
  if ((session.session_id || "").toLowerCase().includes(lower)) return true;
  if ((session.source_ip || "").toLowerCase().includes(lower)) return true;
  if ((session.decoy_name || "").toLowerCase().includes(lower)) return true;
  const cmds = session.commands || [];
  for (const cmd of cmds) {
    const cmdStr = typeof cmd === "string" ? cmd : cmd?.input || cmd?.command || "";
    if (cmdStr.toLowerCase().includes(lower)) return true;
  }
  return false;
}

export default function Sessions({ sessions: sessionsData, refresh: _refresh }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [selectedId, setSelectedId] = useState(null);
  const [replayData, setReplayData] = useState(null);
  const [replayLoading, setReplayLoading] = useState(false);
  const [replayCache, setReplayCache] = useState({});

  // Read state from URL params
  const searchQuery = searchParams.get("q") || "";
  const sevFilter = searchParams.get("severity") || "all";
  const sortKey = searchParams.get("sort") || null;
  const sortDir = searchParams.get("dir") || "desc";

  // Helper to update URL params without losing others
  const updateParams = useCallback(
    (updates) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(updates)) {
            if (v === null || v === undefined || v === "" || v === "all") {
              next.delete(k);
            } else {
              next.set(k, v);
            }
          }
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const setSevFilter = useCallback((sev) => updateParams({ severity: sev }), [updateParams]);

  const handleSort = useCallback(
    (key) => {
      if (sortKey === key) {
        updateParams({ sort: key, dir: sortDir === "asc" ? "desc" : "asc" });
      } else {
        updateParams({ sort: key, dir: "desc" });
      }
    },
    [sortKey, sortDir, updateParams],
  );

  const clearSearch = useCallback(() => updateParams({ q: null }), [updateParams]);

  const rawList = useMemo(() => sessionsData?.sessions || [], [sessionsData]);

  // Filter by search query
  const searchFiltered = useMemo(() => {
    if (!searchQuery) return rawList;
    return rawList.filter((sess) => matchesSearch(sess, searchQuery));
  }, [rawList, searchQuery]);

  // Filter by severity
  const filteredList = useMemo(() => {
    if (sevFilter === "all") return searchFiltered;
    return searchFiltered.filter((sess) => sess.max_severity === sevFilter);
  }, [searchFiltered, sevFilter]);

  // Sort
  const sessionsList = useMemo(() => {
    if (!sortKey) return filteredList;
    return [...filteredList].sort((a, b) => compareSessions(a, b, sortKey, sortDir));
  }, [filteredList, sortKey, sortDir]);

  // Find the session object for the drawer header
  const selectedSession = useMemo(
    () => (selectedId ? rawList.find((sess) => sess.session_id === selectedId) || null : null),
    [selectedId, rawList],
  );

  const openReplay = useCallback(
    async (sid) => {
      if (sid === selectedId) {
        // Toggle off
        setSelectedId(null);
        setReplayData(null);
        return;
      }
      setSelectedId(sid);

      if (replayCache[sid]) {
        setReplayData(replayCache[sid]);
        return;
      }

      setReplayLoading(true);
      setReplayData(null);
      try {
        const data = await fetchSessionReplay(sid);
        setReplayData(data);
        setReplayCache((prev) => ({ ...prev, [sid]: data }));
      } catch (err) {
        console.warn("Replay fetch failed:", err);
        setReplayData(null);
      } finally {
        setReplayLoading(false);
      }
    },
    [selectedId, replayCache],
  );

  const closeReplay = useCallback(() => {
    setSelectedId(null);
    setReplayData(null);
  }, []);

  // ESC to close
  useEffect(() => {
    const handler = (e) => {
      if (e.key === "Escape" && selectedId) closeReplay();
    };
    document.addEventListener("keydown", handler);
    return () => document.removeEventListener("keydown", handler);
  }, [selectedId, closeReplay]);

  // Count per severity for filter pills (based on search-filtered list)
  const sevCounts = useMemo(() => {
    const counts = { all: searchFiltered.length };
    for (const sess of searchFiltered) {
      const sev = sess.max_severity || "info";
      counts[sev] = (counts[sev] || 0) + 1;
    }
    return counts;
  }, [searchFiltered]);

  return (
    <div style={s.page}>
      {/* Header */}
      <div style={s.header}>
        <div style={s.titleGroup}>
          <span style={s.title}>Sessions</span>
          <span style={s.count}>{sessionsList.length} total</span>
        </div>
        <button
          style={s.exportBtn}
          onClick={() => {
            const rows = sessionsList.map((sess) => [
              sess.session_id || "",
              sess.decoy_name || "",
              sess.source_ip || "",
              sess.max_severity || "info",
              sess.command_count ?? 0,
              formatDuration(sess.duration_seconds),
              sess.triage_status || "pending",
            ]);
            downloadCSV(
              rows,
              [
                "session_id",
                "decoy",
                "source_ip",
                "severity",
                "commands",
                "duration",
                "triage_status",
              ],
              "sessions.csv",
            );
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
      </div>

      {/* Search badge */}
      {searchQuery && (
        <div style={s.searchBadge}>
          <span>Searching: {searchQuery}</span>
          <button style={s.searchClear} onClick={clearSearch} title="Clear search">
            x
          </button>
        </div>
      )}

      {/* Severity filter pills */}
      <div style={s.filterBar}>
        <span style={s.filterLabel}>Severity</span>
        {SEVERITIES.map((sev) => (
          <span
            key={sev}
            style={s.pill(sevFilter === sev)}
            onClick={() => setSevFilter(sev)}
            onMouseOver={(e) => {
              if (sevFilter !== sev) e.currentTarget.style.borderColor = "var(--border-light)";
            }}
            onMouseOut={(e) => {
              if (sevFilter !== sev) e.currentTarget.style.borderColor = "var(--border)";
            }}
          >
            {sev}
            {sevCounts[sev] != null && (
              <span style={{ marginLeft: 4, opacity: 0.7 }}>({sevCounts[sev]})</span>
            )}
          </span>
        ))}
      </div>

      {/* Session table */}
      <div style={s.panel}>
        <div style={s.listBody}>
          {sessionsData === null ? (
            <SkeletonTable rows={8} />
          ) : rawList.length === 0 ? (
            <div style={s.loading}>No sessions recorded yet.</div>
          ) : (
            <SessionList
              sessions={sessionsList}
              compact={false}
              activeId={selectedId}
              onSelect={openReplay}
              onPreview={openReplay}
              sortKey={sortKey}
              sortDir={sortDir}
              onSort={handleSort}
            />
          )}
        </div>
      </div>

      {/* Session detail drawer */}
      <SessionDrawer
        open={!!selectedId}
        session={selectedSession}
        replayData={replayData}
        loading={replayLoading}
        onClose={closeReplay}
      />
    </div>
  );
}
