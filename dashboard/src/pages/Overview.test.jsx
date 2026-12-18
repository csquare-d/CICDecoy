import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Overview from "./Overview";

function renderWithRouter(ui) {
  return render(<MemoryRouter>{ui}</MemoryRouter>);
}

describe("Overview", () => {
  it("renders stat cards with data from stats prop", () => {
    const stats = {
      total_sessions: 42,
      active_sessions: 3,
      total_events: 150,
      unique_ips: 12,
      high_sev_24h: 5,
      kill_chains: 1,
    };
    renderWithRouter(<Overview stats={stats} mitre={null} sseEvents={[]} eventCount={0} />);
    expect(screen.getByText("42")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("150")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("5")).toBeInTheDocument();
  });

  it("renders stat card labels", () => {
    renderWithRouter(<Overview stats={{}} />);
    expect(screen.getByText("Sessions")).toBeInTheDocument();
    expect(screen.getByText("Active Now")).toBeInTheDocument();
    expect(screen.getByText("Events / 24h")).toBeInTheDocument();
    expect(screen.getByText("Unique IPs / 24h")).toBeInTheDocument();
    expect(screen.getByText("High / Crit (24h)")).toBeInTheDocument();
    expect(screen.getByText("Techniques")).toBeInTheDocument();
  });

  it("renders fallback dashes when stats is null", () => {
    // When stats is null, the component renders SkeletonCards (loading placeholders)
    // rather than StatCards with "--" values
    const { container } = renderWithRouter(<Overview stats={null} />);
    // SkeletonCards are rendered as aria-hidden loading placeholders
    const skeletons = container.querySelectorAll("[aria-hidden='true']");
    expect(skeletons.length).toBeGreaterThanOrEqual(5);
  });

  it("renders the LIVE EVENT FEED panel", () => {
    renderWithRouter(<Overview stats={{}} />);
    expect(screen.getByText("LIVE EVENT FEED")).toBeInTheDocument();
    expect(screen.getAllByText(/LIVE/).length).toBeGreaterThanOrEqual(1);
  });

  it("renders the MITRE ATT&CK panel", () => {
    renderWithRouter(<Overview stats={{}} />);
    expect(screen.getByText(/MITRE ATT&CK/)).toBeInTheDocument();
  });

  it("shows empty alert message when no SSE events", () => {
    renderWithRouter(<Overview stats={{}} sseEvents={[]} />);
    expect(screen.getByText(/Listening for events/)).toBeInTheDocument();
  });

  it("renders alert feed items from SSE events", () => {
    const sseEvents = [
      {
        ts: "2024-06-15T10:00:00Z",
        payload: {
          severity: "critical",
          decoy_name: "hp-alpha",
          event_type: "command.exec",
          timestamp: "2024-06-15T10:00:00Z",
          data: { command: "cat /etc/shadow" },
        },
      },
      {
        ts: "2024-06-15T10:00:01Z",
        payload: {
          severity: "high",
          decoy_name: "hp-beta",
          event_type: "auth.attempt",
          timestamp: "2024-06-15T10:00:01Z",
        },
      },
    ];
    renderWithRouter(<Overview stats={{}} sseEvents={sseEvents} />);
    expect(screen.getByText("hp-alpha")).toBeInTheDocument();
    expect(screen.getByText("hp-beta")).toBeInTheDocument();
    expect(screen.getByText("command.exec")).toBeInTheDocument();
    expect(screen.getByText("auth.attempt")).toBeInTheDocument();
  });

  it("filters out info severity from alert feed", () => {
    const sseEvents = [
      {
        ts: "2024-06-15T10:00:00Z",
        payload: {
          severity: "info",
          decoy_name: "hp-info",
          event_type: "connection.new",
          timestamp: "2024-06-15T10:00:00Z",
        },
      },
    ];
    renderWithRouter(<Overview stats={{}} sseEvents={sseEvents} />);
    expect(screen.queryByText("hp-info")).not.toBeInTheDocument();
    expect(screen.getByText(/Listening for events/)).toBeInTheDocument();
  });

  it("renders MITRE heatmap with technique data", () => {
    const mitre = {
      techniques: [
        {
          technique_id: "T1059",
          technique_name: "Scripting",
          tactic: "execution",
          total: 10,
          actors: 2,
        },
      ],
    };
    renderWithRouter(<Overview stats={{}} mitre={mitre} />);
    expect(screen.getByText("T1059")).toBeInTheDocument();
  });

  it("renders MITRE empty state when no techniques", () => {
    renderWithRouter(<Overview stats={{}} mitre={{ techniques: [] }} />);
    expect(screen.getByText(/No MITRE technique data yet/)).toBeInTheDocument();
  });
});
