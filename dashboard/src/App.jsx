import { useEffect, useRef } from "react";
import { Routes, Route, useLocation, useNavigate } from "react-router-dom";
import ApiKeyGate from "./components/ApiKeyGate";
import Header from "./components/Header";
import Footer from "./components/Footer";
import Toast from "./components/Toast";
import Breadcrumb from "./components/Breadcrumb";
import Overview from "./pages/Overview";
import Sessions from "./pages/Sessions";
import SessionDetail from "./pages/SessionDetail";
import Intelligence from "./pages/Intelligence";
import DecoyFleet from "./pages/DecoyFleet";
import Health from "./pages/Health";
import Honeytokens from "./pages/Honeytokens";
import useSSE from "./hooks/useSSE";
import usePolling from "./hooks/usePolling";
import {
  fetchStats,
  fetchSessions,
  fetchMitre,
  fetchEngage,
  fetchTopIPs,
  fetchKillChains,
  fetchHistogram,
  fetchGeo,
  fetchHoneytokens,
  fetchHealth,
} from "./api/client";

const NAV_ROUTES = ["/", "/sessions", "/intelligence", "/honeytokens", "/fleet", "/health"];

/**
 * App — root layout with header, footer, routed pages.
 *
 * All data fetching is centralized here and passed down as props.
 * This avoids duplicate fetches across pages that share data.
 */
export default function App() {
  const location = useLocation();
  const navigate = useNavigate();
  const headerRef = useRef(null);

  // ── Keyboard shortcuts ──
  useEffect(() => {
    function handleKeyDown(e) {
      const tag = (e.target.tagName || "").toLowerCase();
      const isInput =
        tag === "input" || tag === "textarea" || tag === "select" || e.target.isContentEditable;

      // "/" focuses search from anywhere except inputs
      if (e.key === "/" && !isInput) {
        e.preventDefault();
        headerRef.current?.focusSearch();
        return;
      }

      // Escape blurs search / closes panels
      if (e.key === "Escape") {
        headerRef.current?.blurSearch();
        return;
      }

      // Number keys 1-5 navigate (only when not in an input)
      if (!isInput && e.key >= "1" && e.key <= "5") {
        const idx = parseInt(e.key, 10) - 1;
        if (NAV_ROUTES[idx]) {
          e.preventDefault();
          navigate(NAV_ROUTES[idx]);
        }
      }
    }

    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [navigate]);

  // ── SSE live event stream ──
  const { events: sseEvents, connected: sseConnected, eventCount } = useSSE();

  // ── Polled data (each with its own interval) ──
  const { data: stats } = usePolling(fetchStats, 10000);
  const { data: sessions, refresh: refreshSessions } = usePolling(fetchSessions, 15000);
  const { data: mitre } = usePolling(fetchMitre, 30000);
  const { data: engage } = usePolling(fetchEngage, 30000);
  const { data: topIPs } = usePolling(fetchTopIPs, 20000);
  const { data: killChains } = usePolling(fetchKillChains, 30000);
  const { data: histogram } = usePolling(fetchHistogram, 30000);
  const { data: geo } = usePolling(fetchGeo, 60000);
  const { data: honeytokens } = usePolling(fetchHoneytokens, 15000);
  const { data: health } = usePolling(fetchHealth, 15000);

  // Augment stats with SSE status
  const statsWithSSE = stats ? { ...stats, sse_connected: sseConnected } : null;

  return (
    <ApiKeyGate>
      <Header ref={headerRef} stats={statsWithSSE} />

      <main
        style={{
          flex: 1,
          padding: "24px 28px",
          overflow: "auto",
          display: "flex",
          flexDirection: "column",
        }}
      >
        <Breadcrumb />
        <div
          key={location.pathname}
          style={{
            animation: "fadeIn 0.15s ease",
            flex: 1,
            display: "flex",
            flexDirection: "column",
          }}
        >
          <Routes>
            <Route
              path="/"
              element={
                <Overview
                  stats={stats}
                  mitre={mitre}
                  sseEvents={sseEvents}
                  eventCount={eventCount}
                />
              }
            />
            <Route
              path="/sessions"
              element={<Sessions sessions={sessions} refresh={refreshSessions} />}
            />
            <Route path="/sessions/:id" element={<SessionDetail sessions={sessions} />} />
            <Route
              path="/intelligence"
              element={
                <Intelligence
                  killChains={killChains}
                  topIPs={topIPs}
                  engage={engage}
                  geo={geo}
                  histogram={histogram}
                />
              }
            />
            <Route
              path="/honeytokens"
              element={<Honeytokens honeytokens={honeytokens} stats={stats} />}
            />
            <Route path="/fleet" element={<DecoyFleet sessions={sessions} stats={stats} />} />
            <Route path="/health" element={<Health health={health} />} />
          </Routes>
        </div>
      </main>

      <Footer stats={statsWithSSE} />
      <Toast events={sseEvents} />
    </ApiKeyGate>
  );
}
