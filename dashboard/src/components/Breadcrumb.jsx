import { useLocation, Link } from "react-router-dom";

/**
 * Breadcrumb — renders path segments as links separated by "/".
 * Only renders when route depth > 1 (i.e., not on the root Overview page).
 */

const ROUTE_LABELS = {
  sessions: "Sessions",
  intelligence: "Intelligence",
  honeytokens: "Honeytokens",
  fleet: "Decoy Fleet",
  health: "Health",
};

const styles = {
  nav: {
    display: "flex",
    alignItems: "center",
    gap: 6,
    marginBottom: 12,
    fontSize: 11,
    fontFamily: "var(--mono)",
  },
  link: {
    color: "var(--text-muted)",
    textDecoration: "none",
    transition: "color 0.15s",
  },
  separator: {
    color: "var(--text-dim)",
    userSelect: "none",
  },
  current: {
    color: "var(--text)",
    fontWeight: 500,
  },
};

export default function Breadcrumb() {
  const { pathname } = useLocation();
  const segments = pathname.split("/").filter(Boolean);

  if (segments.length === 0) return null;

  return (
    <nav style={styles.nav} aria-label="Breadcrumb">
      <Link to="/" style={styles.link}>
        Overview
      </Link>
      {segments.map((seg, i) => {
        const path = "/" + segments.slice(0, i + 1).join("/");
        const label = ROUTE_LABELS[seg] || seg;
        const isLast = i === segments.length - 1;

        return (
          <span key={path} style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span style={styles.separator}>/</span>
            {isLast ? (
              <span style={styles.current}>{label}</span>
            ) : (
              <Link to={path} style={styles.link}>
                {label}
              </Link>
            )}
          </span>
        );
      })}
    </nav>
  );
}
