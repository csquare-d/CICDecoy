import { useState, useEffect, useRef, useCallback } from "react";

/**
 * Toast -- real-time notification system for critical/high severity events.
 *
 * Fixed position bottom-right, stacking vertically. Auto-dismisses after 5s.
 * Max 3 visible at once (oldest evicted first).
 *
 * Props:
 *   events -- array of SSE events (newest first), from useSSE
 */

const MAX_VISIBLE = 3;
const AUTO_DISMISS_MS = 5000;

const SEV_COLORS = {
  critical: "var(--red)",
  high: "var(--orange)",
};

const sty = {
  container: {
    position: "fixed",
    bottom: 20,
    right: 20,
    zIndex: 1000,
    display: "flex",
    flexDirection: "column-reverse",
    gap: 8,
    pointerEvents: "none",
    maxWidth: 360,
  },
  toast: (entering) => ({
    pointerEvents: "auto",
    display: "flex",
    alignItems: "flex-start",
    gap: 10,
    padding: "12px 14px",
    background: "var(--bg-elevated)",
    border: "1px solid var(--border)",
    borderRadius: "var(--panel-radius)",
    boxShadow: "var(--panel-shadow-lg)",
    cursor: "pointer",
    transform: entering ? "translateX(0)" : "translateX(120%)",
    opacity: entering ? 1 : 0,
    transition: "transform 0.3s ease, opacity 0.3s ease",
    minWidth: 280,
    maxWidth: 360,
  }),
  dot: (color) => ({
    width: 8,
    height: 8,
    borderRadius: "50%",
    background: color,
    flexShrink: 0,
    marginTop: 4,
  }),
  body: {
    flex: 1,
    minWidth: 0,
  },
  eventType: {
    fontFamily: "var(--mono)",
    fontSize: "var(--text-xs)",
    fontWeight: 600,
    color: "var(--text-bright)",
    textTransform: "uppercase",
    letterSpacing: "0.5px",
    marginBottom: 2,
  },
  detail: {
    fontFamily: "var(--mono)",
    fontSize: 10,
    color: "var(--text-dim)",
    display: "flex",
    gap: 10,
  },
  detailVal: {
    color: "var(--text)",
    fontWeight: 500,
  },
  timestamp: {
    fontFamily: "var(--mono)",
    fontSize: 9,
    color: "var(--text-muted)",
    flexShrink: 0,
    marginTop: 2,
    whiteSpace: "nowrap",
  },
};

function formatTime(ts) {
  if (!ts) return "";
  try {
    return new Date(ts).toLocaleTimeString("en-US", {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "";
  }
}

function resolveIP(ev) {
  return ev.source_ip || ev.src_ip || ev.raw_data?.source_ip || ev.raw_data?.src_ip || "--";
}

export default function Toast({ events }) {
  const [toasts, setToasts] = useState([]);
  const seenRef = useRef(new Set());
  const timersRef = useRef(new Map());

  const dismiss = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
    if (timersRef.current.has(id)) {
      clearTimeout(timersRef.current.get(id));
      timersRef.current.delete(id);
    }
  }, []);

  // Watch for new critical/high events
  useEffect(() => {
    if (!events || events.length === 0) return;

    const newest = events[0];
    const sev = newest.severity || newest.max_severity || "";
    if (sev !== "critical" && sev !== "high") return;

    // Build a stable key for dedup
    const evKey =
      newest.event_id ||
      newest.id ||
      `${newest.timestamp}-${newest.event_type}-${resolveIP(newest)}`;

    if (seenRef.current.has(evKey)) return;
    seenRef.current.add(evKey);

    // Keep seen set bounded
    if (seenRef.current.size > 500) {
      const iter = seenRef.current.values();
      for (let i = 0; i < 250; i++) {
        const val = iter.next().value;
        seenRef.current.delete(val);
      }
    }

    const toastId = evKey;

    setToasts((prev) => {
      const next = [
        {
          id: toastId,
          severity: sev,
          eventType: newest.event_type || "event",
          sourceIP: resolveIP(newest),
          timestamp: newest.timestamp,
          entered: false,
        },
        ...prev,
      ];
      // Evict oldest if over max
      if (next.length > MAX_VISIBLE) {
        const evicted = next.slice(MAX_VISIBLE);
        for (const t of evicted) {
          if (timersRef.current.has(t.id)) {
            clearTimeout(timersRef.current.get(t.id));
            timersRef.current.delete(t.id);
          }
        }
        return next.slice(0, MAX_VISIBLE);
      }
      return next;
    });

    // Trigger enter animation on next frame
    requestAnimationFrame(() => {
      setToasts((prev) => prev.map((t) => (t.id === toastId ? { ...t, entered: true } : t)));
    });

    // Auto-dismiss
    const timer = setTimeout(() => dismiss(toastId), AUTO_DISMISS_MS);
    timersRef.current.set(toastId, timer);
  }, [events, dismiss]);

  // Cleanup timers on unmount
  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      for (const t of timers.values()) clearTimeout(t);
      timers.clear();
    };
  }, []);

  if (toasts.length === 0) return null;

  return (
    <div style={sty.container} aria-live="polite" aria-label="Notifications">
      {toasts.map((t) => (
        <div key={t.id} style={sty.toast(t.entered)} onClick={() => dismiss(t.id)} role="alert">
          <div style={sty.dot(SEV_COLORS[t.severity] || "var(--text-muted)")} />
          <div style={sty.body}>
            <div style={sty.eventType}>{t.eventType}</div>
            <div style={sty.detail}>
              <span>
                IP <span style={sty.detailVal}>{t.sourceIP}</span>
              </span>
            </div>
          </div>
          <div style={sty.timestamp}>{formatTime(t.timestamp)}</div>
        </div>
      ))}
    </div>
  );
}
