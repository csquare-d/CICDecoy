import React, { useState, useMemo } from "react";

/**
 * MitreHeatmap — heatmap grid of MITRE technique frequency grouped by tactic.
 * Props:
 *   techniques — [{ technique_id, technique_name, tactic, total, actors }]
 */

/** Map total count to a severity-palette color */
function heatColor(count, max) {
  if (max <= 0 || count <= 0) return "var(--bg-hover)";
  const ratio = count / max;
  if (ratio >= 0.75) return "var(--red)";
  if (ratio >= 0.5) return "var(--orange)";
  if (ratio >= 0.25) return "var(--amber)";
  return "var(--green)";
}

function heatOpacity(count, max) {
  if (max <= 0 || count <= 0) return 0.15;
  const ratio = count / max;
  return 0.3 + ratio * 0.7;
}

const s = {
  container: {
    maxHeight: 340,
    overflowY: "auto",
  },
  tacticGroup: {
    marginBottom: 12,
  },
  tacticHeader: {
    fontSize: 9,
    fontWeight: 700,
    letterSpacing: "0.12em",
    color: "var(--text-dim)",
    textTransform: "uppercase",
    padding: "4px 0 6px 0",
    borderBottom: "1px solid var(--border)",
    marginBottom: 6,
  },
  grid: {
    display: "flex",
    flexWrap: "wrap",
    gap: 4,
  },
  cell: (color, opacity, hovered) => ({
    width: 56,
    height: 32,
    borderRadius: 4,
    backgroundColor: color,
    opacity: hovered ? 1 : opacity,
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    cursor: "default",
    transition: "opacity 0.15s ease",
    position: "relative",
  }),
  cellId: {
    fontFamily: "var(--mono)",
    fontSize: 8,
    color: "var(--text-bright)",
    fontWeight: 600,
    textShadow: "0 1px 3px rgba(0,0,0,0.6)",
    userSelect: "none",
  },
  tooltip: {
    position: "fixed",
    zIndex: 9999,
    background: "var(--bg-panel)",
    border: "1px solid var(--border-light)",
    borderRadius: 6,
    padding: "6px 10px",
    whiteSpace: "nowrap",
    pointerEvents: "none",
    boxShadow: "0 4px 12px rgba(0,0,0,0.5)",
  },
  tooltipName: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text)",
    fontWeight: 600,
  },
  tooltipDetail: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    color: "var(--text-dim)",
    marginTop: 2,
  },
  empty: {
    padding: "40px 20px",
    textAlign: "center",
    color: "var(--text-dim)",
    fontSize: 12,
  },
};

function HeatCell({ t, max }) {
  const [mouse, setMouse] = useState(null);
  const color = heatColor(t.total, max);
  const opacity = heatOpacity(t.total, max);

  return (
    <div
      style={s.cell(color, opacity, !!mouse)}
      onMouseMove={(e) => setMouse({ x: e.clientX, y: e.clientY })}
      onMouseLeave={() => setMouse(null)}
    >
      <a
        href={`https://attack.mitre.org/techniques/${(t.technique_id || "").replace(/\./g, "/")}`}
        target="_blank"
        rel="noopener noreferrer"
        style={{ ...s.cellId, textDecoration: "none", color: "inherit" }}
        onClick={(e) => e.stopPropagation()}
      >
        {t.technique_id}
      </a>
      {mouse && (
        <div style={{ ...s.tooltip, top: mouse.y - 60, left: mouse.x + 12 }}>
          <div style={s.tooltipName}>{t.technique_name || t.technique_id}</div>
          <div style={s.tooltipDetail}>
            {t.total} hit{t.total !== 1 ? "s" : ""} - {t.actors || 0} IP{t.actors !== 1 ? "s" : ""}
          </div>
        </div>
      )}
    </div>
  );
}

const MitreHeatmap = React.memo(function MitreHeatmap({ techniques = [] }) {
  const max = techniques.length > 0 ? Math.max(...techniques.map((t) => t.total)) : 0;

  // Group by tactic
  const grouped = useMemo(() => {
    if (techniques.length === 0) return [];
    const map = {};
    for (const t of techniques) {
      const tactic = t.tactic || "unknown";
      if (!map[tactic]) map[tactic] = [];
      map[tactic].push(t);
    }
    // Sort tactics by total hits descending
    return Object.entries(map).sort(
      (a, b) => b[1].reduce((s, t) => s + t.total, 0) - a[1].reduce((s, t) => s + t.total, 0),
    );
  }, [techniques]);

  if (techniques.length === 0) {
    return (
      <div style={s.empty}>
        No MITRE technique data yet. Deploy decoys to begin mapping adversary behavior.
      </div>
    );
  }

  return (
    <div style={s.container}>
      {grouped.map(([tactic, techs]) => (
        <div key={tactic} style={s.tacticGroup}>
          <div style={s.tacticHeader}>{tactic.replace(/-/g, " ")}</div>
          <div style={s.grid}>
            {techs
              .sort((a, b) => b.total - a.total)
              .map((t, i) => (
                <HeatCell key={t.technique_id + "-" + i} t={t} max={max} />
              ))}
          </div>
        </div>
      ))}
    </div>
  );
});

export default MitreHeatmap;
