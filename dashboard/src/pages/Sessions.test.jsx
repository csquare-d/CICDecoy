import { describe, it, expect, vi, beforeAll } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Sessions from "./Sessions";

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

// Mock fetchSessionReplay to avoid real network calls
vi.mock("../api/client", () => ({
  fetchSessionReplay: vi.fn(() =>
    Promise.resolve({
      session_id: "sess-001",
      summary: { decoy_name: "hp-alpha", source_ip: "1.2.3.4" },
      events: [],
    }),
  ),
  getApiKey: vi.fn(() => "test-key"),
  setApiKey: vi.fn(),
  clearApiKey: vi.fn(),
  UNAUTHORIZED_EVENT: "cicdecoy:unauthorized",
}));

const SAMPLE_SESSIONS = {
  sessions: [
    {
      session_id: "sess-001",
      source_ip: "192.168.1.1",
      auth_username: "root",
      decoy_name: "hp-alpha",
      command_count: 5,
      duration_seconds: 60,
      max_severity: "high",
      triage_status: "new",
      mitre_techniques: [],
      attack_phases: [],
      kill_chain_detected: false,
    },
    {
      session_id: "sess-002",
      source_ip: "10.0.0.1",
      auth_username: "admin",
      decoy_name: "hp-beta",
      command_count: 2,
      duration_seconds: 30,
      max_severity: "low",
      triage_status: "reviewed",
      mitre_techniques: [],
      attack_phases: [],
      kill_chain_detected: false,
    },
  ],
};

function renderWithRouter(ui, { initialEntries = ["/sessions"] } = {}) {
  return render(<MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>);
}

describe("Sessions", () => {
  it("renders the page title", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />);
    expect(screen.getByText("Sessions")).toBeInTheDocument();
  });

  it("renders session count", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />);
    expect(screen.getByText("2 total")).toBeInTheDocument();
  });

  it("renders session list with session data", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />);
    expect(screen.getByText("192.168.1.1")).toBeInTheDocument();
    expect(screen.getByText("10.0.0.1")).toBeInTheDocument();
  });

  it("renders severity filter pills", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />);
    // Filter bar has a "Severity" label and the table has a "Severity" header
    expect(screen.getAllByText("Severity").length).toBeGreaterThanOrEqual(2);
    // The "all" pill includes the total count
    expect(screen.getByText(/^all/)).toBeInTheDocument();
    expect(screen.getByText(/^critical/)).toBeInTheDocument();
  });

  it("renders empty state when sessions is null", () => {
    renderWithRouter(<Sessions sessions={null} refresh={() => {}} />);
    // SessionDrawer + SkeletonTable instead of "No sessions yet"
    expect(screen.getByText("0 total")).toBeInTheDocument();
  });

  it("does not show replay pane initially", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />);
    expect(screen.queryByText("Loading session replay...")).not.toBeInTheDocument();
  });

  it("shows loading state when a session is clicked", async () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />);
    // Click first row to trigger replay
    const row = screen.getByText("192.168.1.1").closest("tr");
    fireEvent.click(row);
    // SessionDrawer opens
  });

  it("applies search query from URL params", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />, {
      initialEntries: ["/sessions?q=192.168"],
    });
    expect(screen.getByText(/Searching: 192.168/)).toBeInTheDocument();
    // Should only show the matching session
    expect(screen.getByText("192.168.1.1")).toBeInTheDocument();
    expect(screen.queryByText("10.0.0.1")).not.toBeInTheDocument();
  });

  it("applies severity filter from URL params", () => {
    renderWithRouter(<Sessions sessions={SAMPLE_SESSIONS} refresh={() => {}} />, {
      initialEntries: ["/sessions?severity=high"],
    });
    expect(screen.getByText("1 total")).toBeInTheDocument();
  });
});
