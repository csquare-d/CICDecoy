import { useEffect, useState } from "react";
import { getApiKey, setApiKey, UNAUTHORIZED_EVENT } from "../api/client";

/**
 * ApiKeyGate -- renders a full-screen prompt for the dashboard API key.
 *
 * Controls a single boolean `unlocked`. When unlocked, children render.
 * When locked, a full-screen overlay collects the key. The key is stored in
 * localStorage so it persists across reloads.
 *
 * The component also listens for the `cicdecoy:unauthorized` window event,
 * which the API client dispatches on 401 responses -- that re-locks the UI.
 */

const s = {
  backdrop: {
    position: "fixed",
    inset: 0,
    background: "var(--bg)",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    zIndex: 9999,
    fontFamily: "var(--sans)",
  },
  card: {
    background: "var(--bg-panel)",
    border: "1px solid var(--border)",
    borderRadius: "var(--panel-radius)",
    padding: 32,
    width: 380,
    maxWidth: "92vw",
    boxSizing: "border-box",
    textAlign: "center",
  },
  logo: {
    fontSize: 18,
    fontWeight: 600,
    color: "var(--text-bright)",
    marginBottom: 24,
  },
  label: {
    display: "block",
    fontSize: 12,
    fontWeight: 500,
    color: "var(--text-dim)",
    marginBottom: 6,
    textAlign: "left",
  },
  input: {
    width: "100%",
    height: 36,
    padding: "0 12px",
    fontFamily: "var(--mono)",
    fontSize: 13,
    background: "var(--bg)",
    color: "var(--text-bright)",
    border: "1px solid var(--border)",
    borderRadius: 6,
    boxSizing: "border-box",
    outline: "none",
    transition: "box-shadow 0.15s, border-color 0.15s",
  },
  inputFocus: {
    borderColor: "var(--accent)",
    boxShadow: "0 0 0 2px var(--border-focus)",
  },
  btn: {
    width: "100%",
    height: 36,
    fontFamily: "var(--sans)",
    fontSize: 13,
    fontWeight: 500,
    cursor: "pointer",
    borderRadius: 6,
    background: "var(--accent)",
    color: "#fff",
    border: "none",
    marginTop: 12,
    transition: "opacity 0.15s",
  },
  btnDisabled: {
    opacity: 0.4,
    cursor: "not-allowed",
  },
  err: {
    fontSize: 12,
    color: "var(--red)",
    marginTop: 8,
    textAlign: "left",
  },
  hint: {
    fontSize: 11,
    color: "var(--text-muted)",
    marginTop: 12,
    lineHeight: 1.5,
    textAlign: "center",
  },
};

export default function ApiKeyGate({ children }) {
  const [unlocked, setUnlocked] = useState(() => !!getApiKey());
  const [value, setValue] = useState("");
  const [err, setErr] = useState("");
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    function onUnauthorized() {
      setUnlocked(false);
      setValue("");
      setErr("Key rejected. Please re-enter.");
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  function submit(e) {
    e.preventDefault();
    const trimmed = value.trim();
    if (!trimmed) {
      setErr("API key is required.");
      return;
    }
    setApiKey(trimmed);
    setErr("");
    setUnlocked(true);
    setValue("");
  }

  if (unlocked) return children;

  const inputStyle = {
    ...s.input,
    ...(focused ? s.inputFocus : {}),
  };

  const canSubmit = !!value.trim();
  const btnStyle = {
    ...s.btn,
    ...(!canSubmit ? s.btnDisabled : {}),
  };

  return (
    <div style={s.backdrop} role="dialog" aria-modal="true" aria-label="API key required">
      <form style={s.card} onSubmit={submit}>
        <div style={s.logo}>CI/CDecoy</div>

        <label style={s.label} htmlFor="cicdecoy-api-key">
          API Key
        </label>
        <input
          id="cicdecoy-api-key"
          type="password"
          style={inputStyle}
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            if (err) setErr("");
          }}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          autoFocus
          autoComplete="off"
          spellCheck={false}
          placeholder="Paste your API key"
        />
        {err && <div style={s.err}>{err}</div>}

        <button type="submit" style={btnStyle} disabled={!canSubmit}>
          Authenticate
        </button>

        <div style={s.hint}>Key is stored in this browser only (localStorage).</div>
      </form>
    </div>
  );
}
