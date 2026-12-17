import { useState, useEffect, useRef, forwardRef, useImperativeHandle } from "react";
import { NavLink, Link, useLocation, useNavigate } from "react-router-dom";
import { clearApiKey, injectTestEvent, injectTestSession, UNAUTHORIZED_EVENT } from "../api/client";

const NAV = [
  { to: "/", label: "Overview" },
  { to: "/sessions", label: "Sessions" },
  { to: "/intelligence", label: "Intelligence" },
  { to: "/honeytokens", label: "Honeytokens" },
  { to: "/fleet", label: "Fleet" },
  { to: "/health", label: "Health" },
];

const THEME_KEY = "cicdecoy-theme";
const THEMES = ["auto", "light", "dark", "high-contrast"];
const THEME_LABELS = { auto: "Auto", light: "Light", dark: "Dark", "high-contrast": "Hi-Con" };

function applyTheme(theme) {
  const root = document.documentElement;
  root.classList.remove("light", "dark", "high-contrast");
  if (theme !== "auto") root.classList.add(theme);
}

function StatusDot({ on, label }) {
  return (
    <span
      title={`${label}: ${on ? "connected" : "disconnected"}`}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 5,
        fontSize: 11,
        color: "var(--text-dim)",
        cursor: "default",
      }}
    >
      <span
        style={{
          width: 7,
          height: 7,
          borderRadius: "50%",
          backgroundColor: on ? "var(--green)" : "var(--red)",
          flexShrink: 0,
        }}
      />
      {label}
    </span>
  );
}

function DropdownMenu({ label, children }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    if (!open) return;
    function close(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false);
    }
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button
        onClick={() => setOpen(!open)}
        style={{
          fontFamily: "var(--sans)",
          fontSize: 12,
          fontWeight: 500,
          padding: "5px 10px",
          borderRadius: 4,
          cursor: "pointer",
          border: "1px solid var(--border)",
          background: open ? "var(--bg-hover)" : "transparent",
          color: "var(--text-dim)",
          display: "flex",
          alignItems: "center",
          gap: 5,
          transition: "all 0.15s",
          lineHeight: 1,
        }}
      >
        {label}
        <span style={{ fontSize: 8 }}>{open ? "\u25B2" : "\u25BC"}</span>
      </button>
      {open && (
        <div
          style={{
            position: "absolute",
            top: "calc(100% + 4px)",
            right: 0,
            minWidth: 160,
            background: "var(--bg-panel)",
            border: "1px solid var(--border)",
            borderRadius: 6,
            boxShadow: "var(--panel-shadow-lg)",
            zIndex: 1001,
            padding: "4px 0",
            animation: "fadeIn 0.1s ease",
          }}
          onClick={() => setOpen(false)}
        >
          {children}
        </div>
      )}
    </div>
  );
}

function DropdownItem({ onClick, active, children }) {
  return (
    <button
      onClick={onClick}
      style={{
        display: "block",
        width: "100%",
        textAlign: "left",
        fontFamily: "var(--sans)",
        fontSize: 12,
        fontWeight: active ? 600 : 400,
        padding: "7px 14px",
        border: "none",
        background: active ? "var(--bg-hover)" : "transparent",
        color: active ? "var(--text-bright)" : "var(--text)",
        cursor: "pointer",
        transition: "background 0.1s",
      }}
      onMouseEnter={(e) => (e.target.style.background = "var(--bg-hover)")}
      onMouseLeave={(e) => (e.target.style.background = active ? "var(--bg-hover)" : "transparent")}
    >
      {children}
    </button>
  );
}

const Header = forwardRef(function Header({ stats }, ref) {
  const location = useLocation();
  const navigate = useNavigate();
  const searchRef = useRef(null);
  const db = stats?.db_connected ?? false;
  const nats = stats?.nats_connected ?? false;
  const sse = stats?.sse_connected ?? false;
  const [searchFocused, setSearchFocused] = useState(false);
  const [searchValue, setSearchValue] = useState("");
  const searchWrapRef = useRef(null);
  const RECENT_KEY = "cicdecoy-recent-searches";

  const [recentSearches, setRecentSearches] = useState(() => {
    try {
      const stored = JSON.parse(window.localStorage.getItem(RECENT_KEY));
      return Array.isArray(stored) ? stored.slice(0, 5) : [];
    } catch {
      return [];
    }
  });

  function addRecentSearch(term) {
    const updated = [term, ...recentSearches.filter((s) => s !== term)].slice(0, 5);
    setRecentSearches(updated);
    try {
      window.localStorage.setItem(RECENT_KEY, JSON.stringify(updated));
    } catch {
      /* localStorage may be unavailable */
    }
  }

  useImperativeHandle(ref, () => ({
    focusSearch() {
      searchRef.current?.focus();
    },
    blurSearch() {
      searchRef.current?.blur();
    },
  }));

  function handleSearchSubmit(term) {
    const trimmed = (term || searchValue).trim();
    if (!trimmed) return;
    addRecentSearch(trimmed);
    navigate(`/sessions?q=${encodeURIComponent(trimmed)}`);
    setSearchValue("");
    searchRef.current?.blur();
  }

  function handleSearchKeyDown(e) {
    if (e.key === "Enter" && searchValue.trim()) {
      handleSearchSubmit();
    }
    if (e.key === "Escape") searchRef.current?.blur();
  }

  const [theme, setTheme] = useState(() => {
    try {
      const stored = window.localStorage.getItem(THEME_KEY);
      return THEMES.includes(stored) ? stored : "auto";
    } catch {
      return "auto";
    }
  });

  useEffect(() => {
    applyTheme(theme);
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch {
      /* localStorage may be unavailable */
    }
  }, [theme]);

  async function handleInject() {
    await injectTestEvent();
  }
  async function handleBurst() {
    for (let i = 0; i < 10; i++) {
      injectTestEvent();
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  async function handleSession() {
    await injectTestSession();
  }
  function handleSignOut() {
    clearApiKey();
    window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
  }

  return (
    <>
      {/* Spacer */}
      <div style={{ height: 48 }} />

      <header
        style={{
          position: "fixed",
          top: 0,
          left: 0,
          right: 0,
          zIndex: 1000,
          display: "flex",
          alignItems: "center",
          height: 48,
          padding: "0 20px",
          gap: 24,
          background: "var(--bg-panel)",
          borderBottom: "1px solid var(--border)",
        }}
      >
        {/* Logo */}
        <Link to="/" style={{ textDecoration: "none", color: "inherit", flexShrink: 0 }}>
          <span
            style={{
              fontSize: 15,
              fontWeight: 600,
              letterSpacing: "-0.02em",
              color: "var(--text-bright)",
              fontFamily: "var(--sans)",
            }}
          >
            CI/CDecoy
          </span>
        </Link>

        {/* Separator */}
        <div style={{ width: 1, height: 20, background: "var(--border)", flexShrink: 0 }} />

        {/* Navigation */}
        <nav style={{ display: "flex", gap: 2, height: "100%", alignItems: "stretch" }}>
          {NAV.map((item) => {
            const active =
              item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to);
            return (
              <NavLink
                key={item.to}
                to={item.to}
                style={{
                  display: "flex",
                  alignItems: "center",
                  padding: "0 12px",
                  fontSize: 13,
                  fontWeight: active ? 500 : 400,
                  fontFamily: "var(--sans)",
                  textDecoration: "none",
                  color: active ? "var(--text-bright)" : "var(--text-dim)",
                  borderBottom: active ? "2px solid var(--accent)" : "2px solid transparent",
                  transition: "color 0.15s",
                }}
              >
                {item.label}
              </NavLink>
            );
          })}
        </nav>

        {/* Spacer pushes right section */}
        <div style={{ flex: 1 }} />

        {/* Search */}
        <div ref={searchWrapRef} style={{ position: "relative", flexShrink: 0 }}>
          <input
            ref={searchRef}
            type="text"
            placeholder="Search..."
            value={searchValue}
            onChange={(e) => setSearchValue(e.target.value)}
            onFocus={() => setSearchFocused(true)}
            onBlur={() => {
              // Delay to allow click on dropdown items
              setTimeout(() => setSearchFocused(false), 150);
            }}
            onKeyDown={handleSearchKeyDown}
            style={{
              width: searchFocused ? 240 : 160,
              height: 28,
              padding: "0 8px",
              fontFamily: "var(--mono)",
              fontSize: 11,
              color: "var(--text)",
              background: "var(--bg-surface)",
              border: searchFocused ? "1px solid var(--accent)" : "1px solid var(--border)",
              borderRadius: 4,
              outline: "none",
              transition: "width 0.2s ease, border-color 0.15s",
            }}
          />
          {searchFocused && recentSearches.length > 0 && !searchValue && (
            <div
              style={{
                position: "absolute",
                top: "calc(100% + 4px)",
                left: 0,
                width: 240,
                background: "var(--bg-panel)",
                border: "1px solid var(--border)",
                borderRadius: 6,
                boxShadow: "var(--panel-shadow-lg)",
                zIndex: 1001,
                padding: "4px 0",
              }}
            >
              <div
                style={{
                  fontSize: 9,
                  fontWeight: 600,
                  letterSpacing: "0.08em",
                  color: "var(--text-muted)",
                  padding: "6px 12px 4px",
                  textTransform: "uppercase",
                }}
              >
                Recent searches
              </div>
              {recentSearches.map((term) => (
                <button
                  key={term}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    handleSearchSubmit(term);
                  }}
                  style={{
                    display: "block",
                    width: "100%",
                    textAlign: "left",
                    fontFamily: "var(--mono)",
                    fontSize: 11,
                    padding: "6px 12px",
                    border: "none",
                    background: "transparent",
                    color: "var(--text)",
                    cursor: "pointer",
                    transition: "background 0.1s",
                  }}
                  onMouseEnter={(e) => (e.target.style.background = "var(--bg-hover)")}
                  onMouseLeave={(e) => (e.target.style.background = "transparent")}
                >
                  {term}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Status */}
        <div style={{ display: "flex", gap: 10, alignItems: "center", flexShrink: 0 }}>
          <StatusDot on={sse} label="SSE" />
          <StatusDot on={nats} label="NATS" />
          <StatusDot on={db} label="DB" />
        </div>

        {/* Separator */}
        <div style={{ width: 1, height: 20, background: "var(--border)", flexShrink: 0 }} />

        {/* Dropdowns */}
        <div style={{ display: "flex", gap: 6, alignItems: "center", flexShrink: 0 }}>
          <DropdownMenu label="Actions">
            <DropdownItem onClick={handleInject}>Inject event</DropdownItem>
            <DropdownItem onClick={handleBurst}>Inject x10</DropdownItem>
            <DropdownItem onClick={handleSession}>Inject session</DropdownItem>
            <div style={{ height: 1, background: "var(--border)", margin: "4px 0" }} />
            <DropdownItem onClick={handleSignOut}>Sign out</DropdownItem>
          </DropdownMenu>

          <DropdownMenu label={THEME_LABELS[theme]}>
            {THEMES.map((t) => (
              <DropdownItem key={t} onClick={() => setTheme(t)} active={theme === t}>
                {THEME_LABELS[t]}
              </DropdownItem>
            ))}
          </DropdownMenu>
        </div>
      </header>
    </>
  );
});

export default Header;
