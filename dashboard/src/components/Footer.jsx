const s = {
  footer: {
    padding: "6px 24px",
    borderTop: "1px solid var(--border)",
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    fontSize: 11,
    fontFamily: "var(--mono)",
    color: "var(--text-muted)",
    background: "var(--bg-panel)",
  },
  segment: {
    display: "flex",
    alignItems: "center",
    gap: 8,
  },
  separator: {
    color: "var(--border-light)",
    margin: "0 2px",
  },
  dot: (on) => ({
    display: "inline-block",
    width: 5,
    height: 5,
    borderRadius: "50%",
    backgroundColor: on ? "var(--green)" : "var(--text-muted)",
    margin: "0 3px",
    verticalAlign: "middle",
  }),
};

export default function Footer({ stats }) {
  const db = stats?.db_connected ?? false;
  const nats = stats?.nats_connected ?? false;

  return (
    <footer style={s.footer}>
      <div style={s.segment}>
        <span>
          NATS: <span style={s.dot(nats)} /> {nats ? "connected" : "disconnected"}
        </span>
        <span style={s.separator}>/</span>
        <span>
          DB: <span style={s.dot(db)} /> {db ? "connected" : "offline"}
        </span>
      </div>

      <div style={s.segment}>
        <span>CI/CDecoy v0.1.0-alpha</span>
      </div>
    </footer>
  );
}
