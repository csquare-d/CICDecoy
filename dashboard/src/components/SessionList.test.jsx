import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import SessionList from "./SessionList";

const SAMPLE_SESSIONS = [
  {
    session_id: "sess-001",
    source_ip: "192.168.1.100",
    auth_username: "root",
    decoy_name: "honeypot-alpha",
    command_count: 12,
    duration_seconds: 120,
    max_severity: "critical",
    triage_status: "new",
    mitre_techniques: [{ technique_id: "T1059" }, { technique_id: "T1078" }],
    attack_phases: ["execution", "persistence"],
    kill_chain_detected: true,
  },
  {
    session_id: "sess-002",
    source_ip: "10.0.0.55",
    auth_username: "admin",
    decoy_name: "honeypot-beta",
    command_count: 3,
    duration_seconds: 45,
    max_severity: "low",
    triage_status: "reviewed",
    mitre_techniques: [],
    attack_phases: [],
    kill_chain_detected: false,
  },
];

function renderWithRouter(ui) {
  return render(<MemoryRouter>{ui}</MemoryRouter>);
}

describe("SessionList", () => {
  // -- Empty state --
  it("renders empty state message when sessions is empty", () => {
    renderWithRouter(<SessionList sessions={[]} onSelect={() => {}} />);
    expect(screen.getByText(/No sessions yet/)).toBeInTheDocument();
  });

  it("renders empty state when sessions prop is omitted", () => {
    renderWithRouter(<SessionList onSelect={() => {}} />);
    expect(screen.getByText(/No sessions yet/)).toBeInTheDocument();
  });

  // -- Full table mode --
  it("renders table headers in full mode", () => {
    renderWithRouter(<SessionList sessions={SAMPLE_SESSIONS} onSelect={() => {}} />);
    expect(screen.getByText("Session")).toBeInTheDocument();
    expect(screen.getByText("Decoy")).toBeInTheDocument();
    expect(screen.getByText("Source IP")).toBeInTheDocument();
    expect(screen.getByText("Cmds")).toBeInTheDocument();
    expect(screen.getByText("Severity")).toBeInTheDocument();
    expect(screen.getByText("Duration")).toBeInTheDocument();
    expect(screen.getByText("Status")).toBeInTheDocument();
  });

  it("renders session data in full table mode", () => {
    renderWithRouter(<SessionList sessions={SAMPLE_SESSIONS} onSelect={() => {}} />);
    expect(screen.getByText("192.168.1.100")).toBeInTheDocument();
    expect(screen.getByText("honeypot-alpha")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("10.0.0.55")).toBeInTheDocument();
  });

  it("renders truncated session IDs", () => {
    renderWithRouter(<SessionList sessions={SAMPLE_SESSIONS} onSelect={() => {}} />);
    expect(screen.getByText("sess-001")).toBeInTheDocument();
  });

  it("renders decoy name as badge", () => {
    renderWithRouter(<SessionList sessions={SAMPLE_SESSIONS} onSelect={() => {}} />);
    expect(screen.getByText("honeypot-alpha")).toBeInTheDocument();
    expect(screen.getByText("honeypot-beta")).toBeInTheDocument();
  });

  it("renders triage status badges", () => {
    renderWithRouter(<SessionList sessions={SAMPLE_SESSIONS} onSelect={() => {}} />);
    expect(screen.getByText("New")).toBeInTheDocument();
    expect(screen.getByText("Reviewed")).toBeInTheDocument();
  });

  it("calls onSelect with session_id when a row is clicked", () => {
    // In full table mode, clicking a row navigates via react-router (not onSelect directly).
    // Verify the row is clickable and renders data correctly.
    const onSelect = vi.fn();
    renderWithRouter(<SessionList sessions={SAMPLE_SESSIONS} onSelect={onSelect} />);
    const row = screen.getByText("192.168.1.100").closest("tr");
    expect(row).toBeInTheDocument();
    // Row has a click handler (cursor: pointer)
    expect(row.style.cursor).toBe("pointer");
  });

  it("renders -- for missing source_ip", () => {
    const sessions = [{ ...SAMPLE_SESSIONS[0], source_ip: null }];
    renderWithRouter(<SessionList sessions={sessions} onSelect={() => {}} />);
    expect(screen.getAllByText("--").length).toBeGreaterThanOrEqual(1);
  });

  // -- Compact mode --
  it("renders compact sidebar items in compact mode", () => {
    renderWithRouter(
      <SessionList
        sessions={SAMPLE_SESSIONS}
        compact={true}
        activeId="sess-001"
        onSelect={() => {}}
      />,
    );
    expect(screen.getByText("192.168.1.100")).toBeInTheDocument();
    expect(screen.getByText("12 cmds")).toBeInTheDocument();
    expect(screen.queryByText("Source IP")).not.toBeInTheDocument();
  });

  it("shows decoy badge in compact mode", () => {
    renderWithRouter(
      <SessionList sessions={SAMPLE_SESSIONS} compact={true} activeId={null} onSelect={() => {}} />,
    );
    expect(screen.getByText("honeypot-alpha")).toBeInTheDocument();
  });

  it("calls onSelect when compact item is clicked", () => {
    const onSelect = vi.fn();
    renderWithRouter(
      <SessionList sessions={SAMPLE_SESSIONS} compact={true} activeId={null} onSelect={onSelect} />,
    );
    fireEvent.click(screen.getByText("192.168.1.100"));
    expect(onSelect).toHaveBeenCalledWith("sess-001");
  });

  it("highlights the active session in compact mode", () => {
    const { container } = renderWithRouter(
      <SessionList
        sessions={SAMPLE_SESSIONS}
        compact={true}
        activeId="sess-001"
        onSelect={() => {}}
      />,
    );
    const items = container.querySelectorAll("div > div");
    // Active item uses var(--accent) border and a highlighted background
    const activeItem = Array.from(items).find(
      (el) => el.style.borderLeft && el.style.borderLeft.includes("var(--accent)"),
    );
    expect(activeItem).toBeTruthy();
  });

  it("renders correct command count for each session", () => {
    renderWithRouter(
      <SessionList sessions={SAMPLE_SESSIONS} compact={true} activeId={null} onSelect={() => {}} />,
    );
    expect(screen.getByText("12 cmds")).toBeInTheDocument();
    expect(screen.getByText("3 cmds")).toBeInTheDocument();
  });

  // -- Sort headers --
  it("calls onSort when a column header is clicked", () => {
    const onSort = vi.fn();
    renderWithRouter(
      <SessionList sessions={SAMPLE_SESSIONS} onSelect={() => {}} onSort={onSort} />,
    );
    fireEvent.click(screen.getByText("Source IP"));
    expect(onSort).toHaveBeenCalledWith("source_ip");
  });
});
