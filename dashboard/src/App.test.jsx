import { describe, it, expect, vi, beforeAll } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import App from "./App";

beforeAll(() => {
  window.matchMedia =
    window.matchMedia ||
    vi.fn().mockImplementation((query) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));
});

// Mock all API client functions to avoid real network calls
vi.mock("./api/client", () => ({
  fetchStats: vi.fn(() =>
    Promise.resolve({ total_sessions: 0, db_connected: true, nats_connected: true }),
  ),
  fetchSessions: vi.fn(() => Promise.resolve({ sessions: [] })),
  fetchMitre: vi.fn(() => Promise.resolve({ techniques: [] })),
  fetchEngage: vi.fn(() => Promise.resolve({ engage: [] })),
  fetchTopIPs: vi.fn(() => Promise.resolve({ ips: [] })),
  fetchKillChains: vi.fn(() => Promise.resolve({ sessions: [] })),
  fetchHistogram: vi.fn(() => Promise.resolve({ buckets: [] })),
  fetchGeo: vi.fn(() => Promise.resolve({ countries: [] })),
  fetchHoneytokens: vi.fn(() => Promise.resolve({ honeytokens: [], total: 0 })),
  fetchHoneytokenEvents: vi.fn(() => Promise.resolve({ events: [] })),
  fetchHealth: vi.fn(() => Promise.resolve({ status: "ok" })),
  injectTestEvent: vi.fn(() => Promise.resolve({})),
  injectTestSession: vi.fn(() => Promise.resolve({})),
  getApiKey: vi.fn(() => "test-key"),
  setApiKey: vi.fn(),
  clearApiKey: vi.fn(),
  UNAUTHORIZED_EVENT: "cicdecoy:unauthorized",
}));

// Mock useSSE to avoid EventSource usage
vi.mock("./hooks/useSSE", () => ({
  default: () => ({ events: [], connected: false, eventCount: 0 }),
}));

function renderApp(route = "/") {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <App />
    </MemoryRouter>,
  );
}

describe("App", () => {
  it("renders the Header with nav links", () => {
    renderApp();
    expect(screen.getAllByText("Overview").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Sessions/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Intelligence").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Fleet").length).toBeGreaterThanOrEqual(1);
  });

  it("renders the Footer", () => {
    renderApp();
    expect(screen.getAllByText(/CI\/CDecoy/).length).toBeGreaterThanOrEqual(1);
  });

  it("renders Overview page on root route", () => {
    renderApp("/");
    expect(screen.getByText("LIVE EVENT FEED")).toBeInTheDocument();
    expect(screen.getByText(/MITRE ATT&CK/)).toBeInTheDocument();
  });

  it("renders Sessions page on /sessions route", () => {
    renderApp("/sessions");
    expect(screen.getAllByText(/Sessions/).length).toBeGreaterThanOrEqual(1);
  });

  it("renders Intelligence page on /intelligence route", () => {
    renderApp("/intelligence");
    expect(screen.getByText("Top Attackers")).toBeInTheDocument();
    expect(screen.getByText("Source Geography")).toBeInTheDocument();
  });

  it("renders DecoyFleet page on /fleet route", async () => {
    renderApp("/fleet");
    // Initial render shows skeleton; after data loads "DECOY FLEET" title appears
    // Wait for the section title to appear after async data resolves
    await screen.findByText(/DECOY FLEET/);
    expect(screen.getAllByText(/DECOY FLEET/).length).toBeGreaterThanOrEqual(1);
  });
});
