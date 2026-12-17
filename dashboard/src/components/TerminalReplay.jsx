import { useRef } from "react";
import SeverityBadge from "./SeverityBadge";

/**
 * TerminalReplay -- terminal-style session replay panel.
 *
 * GitHub-dark background (#0d1117), monospace text, green/red prompts,
 * right-aligned timestamps, and grouped command-response pairs.
 * No header -- this component lives inside SessionDrawer which provides context.
 *
 * Props:
 *   data      -- { session_id, summary, events } from /api/sessions/{id}/replay
 *   onClose   -- callback to close the replay view
 */

const GAP_THRESHOLD_MS = 5000;

const sty = {
  container: {
    display: "flex",
    flexDirection: "column",
    height: "100%",
    background: "#0d1117",
    border: "1px solid #21262d",
    borderRadius: 6,
    overflow: "hidden",
  },
  terminal: {
    flex: 1,
    overflowY: "auto",
    padding: "16px 20px",
    fontFamily: "var(--mono)",
    fontSize: 12,
    lineHeight: 1.6,
    scrollBehavior: "smooth",
  },
  cmdPair: {
    marginBottom: 8,
  },
};

function fmtTime(iso) {
  return new Date(iso).toLocaleTimeString("en-US", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function techStr(arr) {
  if (!arr || arr.length === 0) return "";
  return arr
    .map((t) => (typeof t === "object" ? t.technique_id : t))
    .filter(Boolean)
    .join(", ");
}

// -- Terminal line sub-components --

function Timestamp({ time }) {
  return (
    <span
      style={{
        fontFamily: "var(--mono)",
        fontSize: 10,
        color: "#484f58",
        flexShrink: 0,
        marginLeft: 16,
        marginTop: 2,
        textAlign: "right",
      }}
    >
      {time}
    </span>
  );
}

function GapIndicator({ deltaMs }) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        gap: 10,
        margin: "10px 0",
        fontSize: 9,
        color: "#484f58",
        opacity: 0.7,
      }}
    >
      <div style={{ flex: 1, borderTop: "1px dashed #21262d" }} />
      <span style={{ fontFamily: "var(--mono)", letterSpacing: "0.5px" }}>
        {(deltaMs / 1000).toFixed(1)}s pause
      </span>
      <div style={{ flex: 1, borderTop: "1px dashed #21262d" }} />
    </div>
  );
}

function LifecycleEvent({ time, color, label, detail }) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        padding: "5px 0",
        margin: "3px 0",
        fontSize: 11,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <span
          style={{
            width: 7,
            height: 7,
            borderRadius: "50%",
            backgroundColor: color,
            flexShrink: 0,
          }}
        />
        <span
          style={{
            fontFamily: "var(--mono)",
            textTransform: "uppercase",
            letterSpacing: "0.5px",
            color,
            fontSize: 10,
            fontWeight: 600,
          }}
        >
          {label}
        </span>
        {detail && (
          <span style={{ color: "#8b949e", fontFamily: "var(--mono)", fontSize: 10 }}>
            {detail}
          </span>
        )}
      </div>
      <Timestamp time={time} />
    </div>
  );
}

function CommandLine({ time, cmd, severity, mitre, isRoot }) {
  const isHigh = severity === "critical" || severity === "high";
  const mitreIds = techStr(mitre);
  const promptColor = isRoot ? "#f85149" : "#3fb950";
  const promptChar = isRoot ? "#" : "$";

  return (
    <div
      style={{
        display: "flex",
        justifyContent: "space-between",
        alignItems: "flex-start",
        marginBottom: 1,
        padding: "2px 0",
      }}
    >
      <div style={{ flex: 1, minWidth: 0 }}>
        <span style={{ color: promptColor, opacity: 0.7 }}>{promptChar} </span>
        <span style={{ color: "#c9d1d9", fontWeight: 500 }}>{cmd}</span>
        {isHigh && (
          <SeverityBadge
            severity={severity}
            style={{ marginLeft: 6, fontSize: 8, padding: "1px 5px", verticalAlign: "middle" }}
          />
        )}
        {mitreIds && (
          <span
            style={{
              color: "var(--purple)",
              fontSize: 9,
              marginLeft: 8,
              opacity: 0.7,
              fontWeight: 500,
            }}
          >
            {mitreIds}
          </span>
        )}
      </div>
      <Timestamp time={time} />
    </div>
  );
}

function ResponseBlock({ text }) {
  if (!text || text === "...") return null;
  return (
    <div style={{ marginBottom: 2, paddingLeft: 16 }}>
      <span
        style={{
          color: "#8b949e",
          whiteSpace: "pre-wrap",
          wordBreak: "break-all",
          fontSize: 12,
          lineHeight: 1.6,
        }}
      >
        {text}
      </span>
    </div>
  );
}

// -- Main component --

export default function TerminalReplay({ data, onClose: _onClose }) {
  const termRef = useRef(null);
  const summary = data?.summary || {};
  const events = data?.events || [];

  // Determine if the session user is root
  const username = summary.username || "";
  const isRoot = username === "root";

  return (
    <div style={sty.container}>
      {/* Terminal */}
      <div style={sty.terminal} ref={termRef}>
        {events.map((ev, i) => {
          const timeStr = fmtTime(ev.timestamp);
          const etype = ev.event_type;
          const elements = [];

          // Timing gap
          if (ev.delta_ms != null && ev.delta_ms > GAP_THRESHOLD_MS && i > 0) {
            elements.push(<GapIndicator key={`gap-${i}`} deltaMs={ev.delta_ms} />);
          }

          // Lifecycle events
          if (etype === "connection.new") {
            elements.push(
              <LifecycleEvent
                key={`ev-${i}`}
                time={timeStr}
                color="#58a6ff"
                label="connection opened"
                detail={ev.source_ip}
              />,
            );
            return elements;
          }
          if (etype === "auth.success") {
            const user = ev.raw_data?.username || ev.raw_data?.user || summary.username || "";
            elements.push(
              <LifecycleEvent
                key={`ev-${i}`}
                time={timeStr}
                color="#3fb950"
                label="authenticated"
                detail={user}
              />,
            );
            return elements;
          }
          if (etype === "session.end" || etype === "session.close") {
            elements.push(
              <LifecycleEvent
                key={`ev-${i}`}
                time={timeStr}
                color="#8b949e"
                label="session closed"
              />,
            );
            return elements;
          }

          // Command response (standalone)
          if (etype === "command.response") {
            const resp = ev.response || ev.raw_data?.response || ev.raw_data?.output || "";
            elements.push(<ResponseBlock key={`ev-${i}`} text={resp} />);
            return elements;
          }

          // Command exec -- wrap command + response in a grouped pair
          if (etype === "command.exec" || etype === "command") {
            const cmd = ev.command || ev.raw_data?.command || ev.raw_data?.input || "";
            const resp = ev.response || ev.raw_data?.response || "";

            elements.push(
              <div key={`pair-${i}`} style={sty.cmdPair}>
                <CommandLine
                  time={timeStr}
                  cmd={cmd}
                  severity={ev.severity}
                  mitre={ev.mitre_techniques}
                  isRoot={isRoot}
                />
                {resp && resp !== "..." && <ResponseBlock text={resp} />}
              </div>,
            );
            return elements;
          }

          // Generic event
          elements.push(
            <LifecycleEvent key={`ev-${i}`} time={timeStr} color="#8b949e" label={etype} />,
          );
          return elements;
        })}
      </div>
    </div>
  );
}
