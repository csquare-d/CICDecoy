import React, { useRef, useCallback } from "react";
import { Link, useNavigate } from "react-router-dom";
import { SeverityDot } from "./SeverityBadge";
import SeverityBadge from "./SeverityBadge";
import { formatDuration } from "../utils";

/**
 * SessionList -- renders session rows as a clean data table.
 *
 * Features:
 *   - Proper <table> with sticky uppercase headers
 *   - Severity dot + text badge
 *   - Truncated monospace session ID (8 chars, full ID on hover)
 *   - Source IP as clickable monospace filter link
 *   - Compact triage badge with subtle background
 *   - Active row: left accent border, brighter background
 *   - No zebra stripes; hover highlight only
 *
 * Props:
 *   sessions       -- array from /api/sessions
 *   compact        -- boolean, true for sidebar compact list
 *   activeId       -- session_id currently selected
 *   onSelect       -- (session_id) => void
 *   onPreview      -- (session_id) => void  (opens drawer preview)
 *   sortKey        -- current sort key
 *   sortDir        -- 'asc' | 'desc'
 *   onSort         -- (key) => void
 */

/** Truncate a session ID to 8 chars for display */
function truncId(id) {
  if (!id) return "--";
  return id.slice(0, 8);
}

const TRIAGE_COLORS = {
  new: { bg: "rgba(110,118,129,0.1)", fg: "var(--text-dim)", label: "New" },
  in_progress: { bg: "var(--blue-dim)", fg: "var(--blue)", label: "In Progress" },
  reviewed: { bg: "var(--green-dim)", fg: "var(--green)", label: "Reviewed" },
  escalated: { bg: "var(--red-dim)", fg: "var(--red)", label: "Escalated" },
};

function TriageBadge({ status }) {
  const t = TRIAGE_COLORS[status] || TRIAGE_COLORS.new;
  return (
    <span
      style={{
        fontFamily: "var(--mono)",
        fontSize: 10,
        fontWeight: 600,
        padding: "2px 6px",
        borderRadius: 3,
        textTransform: "capitalize",
        letterSpacing: "0.3px",
        whiteSpace: "nowrap",
        background: t.bg,
        color: t.fg,
      }}
    >
      {t.label}
    </span>
  );
}

const s = {
  table: { width: "100%", borderCollapse: "collapse" },
  th: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    textTransform: "uppercase",
    letterSpacing: "0.05em",
    color: "var(--text-muted)",
    fontWeight: 600,
    textAlign: "left",
    padding: "8px 12px",
    borderBottom: "1px solid var(--border)",
    background: "var(--bg-panel)",
    position: "sticky",
    top: 0,
    zIndex: 2,
    cursor: "pointer",
    userSelect: "none",
  },
  thActive: {
    color: "var(--text)",
  },
  sortArrow: {
    marginLeft: 4,
    fontSize: 8,
    opacity: 0.6,
  },
  td: {
    padding: "8px 12px",
    fontSize: 12,
    borderBottom: "1px solid rgba(28,28,30,0.3)",
    verticalAlign: "middle",
  },
  row: (active) => ({
    cursor: "pointer",
    background: active ? "rgba(88,166,255,0.06)" : "transparent",
    borderLeft: active ? "2px solid var(--accent)" : "2px solid transparent",
  }),
  sessionId: {
    fontFamily: "var(--mono)",
    fontSize: 12,
    color: "var(--text-dim)",
    letterSpacing: "0.3px",
  },
  sourceIp: {
    fontFamily: "var(--mono)",
    fontSize: 12,
    color: "var(--text)",
    textDecoration: "none",
  },
  decoyBadge: {
    display: "inline-block",
    fontFamily: "var(--mono)",
    fontSize: 10,
    padding: "2px 6px",
    borderRadius: 3,
    background: "var(--cyan-dim)",
    color: "var(--cyan)",
    fontWeight: 500,
    letterSpacing: "0.3px",
    whiteSpace: "nowrap",
  },
  countCell: {
    fontFamily: "var(--mono)",
    fontSize: 12,
    color: "var(--text-dim)",
    textAlign: "center",
  },
  durationCell: {
    fontFamily: "var(--mono)",
    fontSize: 12,
    color: "var(--text-dim)",
  },
  severityCell: {
    display: "inline-flex",
    alignItems: "center",
    gap: 6,
  },
  // Compact mode
  compactItem: (active) => ({
    display: "flex",
    alignItems: "center",
    gap: 10,
    padding: "8px 12px",
    cursor: "pointer",
    borderBottom: "1px solid rgba(28,28,30,0.3)",
    fontSize: 12,
    borderLeft: active ? "2px solid var(--accent)" : "2px solid transparent",
    background: active ? "rgba(88,166,255,0.06)" : "transparent",
  }),
  scIp: { fontFamily: "var(--mono)", color: "var(--text)", fontSize: 12, minWidth: 90 },
  scCmds: {
    fontFamily: "var(--mono)",
    color: "var(--text-dim)",
    fontSize: 10,
    marginLeft: "auto",
  },
  empty: {
    padding: "60px 20px",
    textAlign: "center",
    color: "var(--text-dim)",
    fontSize: 12,
  },
  emptyText: {
    fontSize: 12,
    color: "var(--text-dim)",
    marginBottom: 4,
  },
  emptyHint: {
    fontSize: 10,
    color: "var(--text-muted)",
  },
  previewBtn: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    fontWeight: 500,
    padding: "3px 8px",
    borderRadius: 3,
    border: "1px solid var(--border)",
    background: "var(--bg)",
    color: "var(--text-dim)",
    cursor: "pointer",
    whiteSpace: "nowrap",
    letterSpacing: "0.3px",
  },
};

function EmptyState() {
  return (
    <div style={s.empty}>
      <div style={s.emptyText}>No sessions yet</div>
      <div style={s.emptyHint}>Inject test events or SSH to port 2222 to begin</div>
    </div>
  );
}

const SessionList = React.memo(function SessionList({
  sessions = [],
  compact = false,
  activeId = null,
  onSelect,
  onPreview = null,
  sortKey = null,
  sortDir = "desc",
  onSort = null,
}) {
  const navigate = useNavigate();
  const rowsRef = useRef([]);

  const focusRow = useCallback((index) => {
    const rows = rowsRef.current;
    if (index >= 0 && index < rows.length && rows[index]) {
      rows[index].focus();
    }
  }, []);

  const handleRowKeyDown = useCallback(
    (e, index, sessionId) => {
      switch (e.key) {
        case "ArrowDown":
          e.preventDefault();
          focusRow(index + 1);
          break;
        case "ArrowUp":
          e.preventDefault();
          focusRow(index - 1);
          break;
        case "Enter":
          e.preventDefault();
          onSelect?.(sessionId);
          break;
        default:
          break;
      }
    },
    [focusRow, onSelect],
  );

  if (sessions.length === 0) {
    return <EmptyState />;
  }

  // -- Compact sidebar list --
  if (compact) {
    return (
      <div role="list" aria-label="Session list (compact)">
        {sessions.map((sess, i) => {
          const isActive = activeId === sess.session_id;
          return (
            <div
              key={sess.session_id}
              role="listitem"
              tabIndex={0}
              ref={(el) => {
                rowsRef.current[i] = el;
              }}
              style={s.compactItem(isActive)}
              onClick={() => onSelect(sess.session_id)}
              onKeyDown={(e) => handleRowKeyDown(e, i, sess.session_id)}
              onMouseOver={(e) => {
                if (!isActive) e.currentTarget.style.background = "var(--bg-hover)";
              }}
              onMouseOut={(e) => {
                if (!isActive) e.currentTarget.style.background = "transparent";
              }}
            >
              <SeverityDot severity={sess.max_severity} size={6} />
              <span style={s.scIp}>{sess.source_ip || "--"}</span>
              {sess.decoy_name ? (
                <Link
                  to={`/sessions?q=${encodeURIComponent(sess.decoy_name)}`}
                  style={{ ...s.decoyBadge, textDecoration: "none", cursor: "pointer" }}
                  onClick={(e) => e.stopPropagation()}
                  onMouseOver={(e) => {
                    e.currentTarget.style.textDecoration = "underline";
                  }}
                  onMouseOut={(e) => {
                    e.currentTarget.style.textDecoration = "none";
                  }}
                >
                  {sess.decoy_name}
                </Link>
              ) : (
                <span style={s.decoyBadge}>--</span>
              )}
              <span style={s.scCmds}>{sess.command_count || 0} cmds</span>
            </div>
          );
        })}
      </div>
    );
  }

  // Sort arrow helper
  const arrow = (key) => {
    if (sortKey !== key) return null;
    return <span style={s.sortArrow}>{sortDir === "asc" ? "\u25B2" : "\u25BC"}</span>;
  };

  const thStyle = (key) => ({
    ...s.th,
    ...(sortKey === key ? s.thActive : {}),
  });

  const ariaSortAttr = (key) => {
    if (sortKey !== key) return undefined;
    return sortDir === "asc" ? "ascending" : "descending";
  };

  // -- Full table --
  return (
    <table style={s.table} aria-label="Active sessions">
      <thead>
        <tr>
          <th
            style={{ ...s.th, width: 30, padding: "8px 6px" }}
            scope="col"
            aria-label="Severity indicator"
          />
          <th
            style={thStyle("session_id")}
            scope="col"
            aria-sort={ariaSortAttr("session_id")}
            onClick={() => onSort?.("session_id")}
          >
            Session{arrow("session_id")}
          </th>
          <th
            style={thStyle("decoy_name")}
            scope="col"
            aria-sort={ariaSortAttr("decoy_name")}
            onClick={() => onSort?.("decoy_name")}
          >
            Decoy{arrow("decoy_name")}
          </th>
          <th
            style={thStyle("source_ip")}
            scope="col"
            aria-sort={ariaSortAttr("source_ip")}
            onClick={() => onSort?.("source_ip")}
          >
            Source IP{arrow("source_ip")}
          </th>
          <th
            style={{ ...thStyle("command_count"), textAlign: "center" }}
            scope="col"
            aria-sort={ariaSortAttr("command_count")}
            onClick={() => onSort?.("command_count")}
          >
            Cmds{arrow("command_count")}
          </th>
          <th
            style={thStyle("duration_seconds")}
            scope="col"
            aria-sort={ariaSortAttr("duration_seconds")}
            onClick={() => onSort?.("duration_seconds")}
          >
            Duration{arrow("duration_seconds")}
          </th>
          <th
            style={thStyle("max_severity")}
            scope="col"
            aria-sort={ariaSortAttr("max_severity")}
            onClick={() => onSort?.("max_severity")}
          >
            Severity{arrow("max_severity")}
          </th>
          <th
            style={thStyle("triage_status")}
            scope="col"
            aria-sort={ariaSortAttr("triage_status")}
            onClick={() => onSort?.("triage_status")}
          >
            Status{arrow("triage_status")}
          </th>
          {onPreview && (
            <th
              style={{ ...s.th, width: 60, cursor: "default" }}
              scope="col"
              aria-label="Actions"
            />
          )}
        </tr>
      </thead>
      <tbody>
        {sessions.map((sess, i) => {
          const isActive = activeId === sess.session_id;
          return (
            <tr
              key={sess.session_id}
              style={s.row(isActive)}
              tabIndex={0}
              ref={(el) => {
                rowsRef.current[i] = el;
              }}
              onClick={() => navigate(`/sessions/${encodeURIComponent(sess.session_id)}`)}
              onKeyDown={(e) => handleRowKeyDown(e, i, sess.session_id)}
              onMouseOver={(e) => {
                if (!isActive)
                  for (const td of e.currentTarget.cells || [])
                    td.style.background = "var(--bg-hover)";
              }}
              onMouseOut={(e) => {
                if (!isActive)
                  for (const td of e.currentTarget.cells || []) td.style.background = "";
              }}
            >
              <td style={{ ...s.td, padding: "8px 6px", textAlign: "center" }}>
                <SeverityDot severity={sess.max_severity} size={6} />
              </td>
              <td style={s.td}>
                <span style={s.sessionId} title={sess.session_id}>
                  {truncId(sess.session_id)}
                </span>
              </td>
              <td style={s.td}>
                {sess.decoy_name ? (
                  <Link
                    to={`/sessions?q=${encodeURIComponent(sess.decoy_name)}`}
                    style={{ ...s.decoyBadge, textDecoration: "none", cursor: "pointer" }}
                    onClick={(e) => e.stopPropagation()}
                    onMouseOver={(e) => {
                      e.currentTarget.style.textDecoration = "underline";
                    }}
                    onMouseOut={(e) => {
                      e.currentTarget.style.textDecoration = "none";
                    }}
                  >
                    {sess.decoy_name}
                  </Link>
                ) : (
                  <span style={s.decoyBadge}>--</span>
                )}
              </td>
              <td style={s.td}>
                {sess.source_ip ? (
                  <Link
                    to={`/sessions?q=${encodeURIComponent(sess.source_ip)}`}
                    style={s.sourceIp}
                    onClick={(e) => e.stopPropagation()}
                    onMouseOver={(e) => {
                      e.currentTarget.style.textDecoration = "underline";
                    }}
                    onMouseOut={(e) => {
                      e.currentTarget.style.textDecoration = "none";
                    }}
                  >
                    {sess.source_ip}
                  </Link>
                ) : (
                  <span
                    style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text-dim)" }}
                  >
                    --
                  </span>
                )}
              </td>
              <td style={{ ...s.td, ...s.countCell }}>{sess.command_count || 0}</td>
              <td style={{ ...s.td, ...s.durationCell }}>
                {formatDuration(sess.duration_seconds)}
              </td>
              <td style={s.td}>
                <span style={s.severityCell}>
                  <SeverityDot severity={sess.max_severity} size={6} />
                  <SeverityBadge severity={sess.max_severity} />
                </span>
              </td>
              <td style={s.td}>
                <TriageBadge status={sess.triage_status} />
              </td>
              {onPreview && (
                <td style={{ ...s.td, textAlign: "center" }}>
                  <button
                    style={s.previewBtn}
                    onClick={(e) => {
                      e.stopPropagation();
                      onPreview(sess.session_id);
                    }}
                    onMouseOver={(e) => {
                      e.currentTarget.style.borderColor = "var(--text-dim)";
                      e.currentTarget.style.color = "var(--text)";
                    }}
                    onMouseOut={(e) => {
                      e.currentTarget.style.borderColor = "var(--border)";
                      e.currentTarget.style.color = "var(--text-dim)";
                    }}
                    title="Quick preview"
                  >
                    Preview
                  </button>
                </td>
              )}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
});

export default SessionList;
