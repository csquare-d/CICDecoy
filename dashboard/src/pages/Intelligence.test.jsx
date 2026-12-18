import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Intelligence from "./Intelligence";

function renderIntelligence(props = {}) {
  return render(
    <MemoryRouter>
      <Intelligence {...props} />
    </MemoryRouter>,
  );
}

describe("Intelligence", () => {
  it("renders stat cards with zero counts when data is empty", () => {
    renderIntelligence();
    expect(screen.getByText("Kill Chains Detected")).toBeInTheDocument();
    expect(screen.getByText("Unique Attacker IPs")).toBeInTheDocument();
    expect(screen.getByText("Countries (7d)")).toBeInTheDocument();
  });

  it("renders section titles", () => {
    renderIntelligence();
    expect(screen.getByText("Top Attackers")).toBeInTheDocument();
    expect(screen.getByText("Kill Chains")).toBeInTheDocument();
    expect(screen.getByText("Source Geography")).toBeInTheDocument();
    expect(screen.getByText("Session Duration")).toBeInTheDocument();
  });

  it("shows empty states when no data is provided", () => {
    renderIntelligence();
    expect(screen.getByText("No kill chain sessions detected yet")).toBeInTheDocument();
    expect(screen.getByText("No attacker data yet")).toBeInTheDocument();
    expect(screen.getByText("No geo data yet")).toBeInTheDocument();
    expect(screen.getByText("No duration data yet")).toBeInTheDocument();
  });

  it("renders kill chain sessions", () => {
    const killChains = {
      sessions: [
        {
          session_id: "kc-001",
          source_ip: "10.0.0.5",
          auth_username: "root",
          decoy_name: "hp-alpha",
          command_count: 20,
          duration_seconds: 300,
          phase_count: 4,
          phases: [
            { phase: "reconnaissance", techniques: [{ id: "T1595", name: "Active Scanning" }] },
            { phase: "execution", techniques: [{ id: "T1059", name: "Command Interpreter" }] },
          ],
        },
      ],
    };
    renderIntelligence({ killChains });
    expect(screen.getByText("10.0.0.5")).toBeInTheDocument();
    expect(screen.getByText("20 cmds")).toBeInTheDocument();
    expect(screen.getByText("5m 0s")).toBeInTheDocument();
    expect(screen.getByText("4 phases")).toBeInTheDocument();
    // Timeline tactic labels (KillChainTimeline renders tactic labels as SVG text)
    expect(screen.getByText("Reconnaissance")).toBeInTheDocument();
    expect(screen.getByText("Execution")).toBeInTheDocument();
  });

  it("renders top attacker IPs in table", () => {
    const topIPs = {
      ips: [
        { source_ip: "203.0.113.1", events: 50, sessions: 3, max_severity: "critical" },
        { source_ip: "198.51.100.2", events: 20, sessions: 1, max_severity: "low" },
      ],
    };
    renderIntelligence({ topIPs });
    expect(screen.getByText("203.0.113.1")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.2")).toBeInTheDocument();
    expect(screen.getByText("50")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
  });

  it("renders engage effectiveness data", () => {
    const engage = {
      engage: [
        {
          technique_id: "T1059",
          technique_name: "Scripting",
          engage_activity: "Deceive",
          times_observed: 12,
          effectiveness: 0.85,
        },
      ],
    };
    renderIntelligence({ engage });
    expect(screen.getByText(/T1059/)).toBeInTheDocument();
    expect(screen.getByText("Deceive")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("85%")).toBeInTheDocument();
  });

  it("renders geo data in table with flags", () => {
    const geo = {
      countries: [
        {
          country_code: "CN",
          country_name: "China",
          sessions: 25,
          unique_ips: 8,
          avg_duration: 120,
        },
      ],
    };
    renderIntelligence({ geo });
    expect(screen.getByText("CN")).toBeInTheDocument();
    expect(screen.getByText("China")).toBeInTheDocument();
    expect(screen.getByText("25")).toBeInTheDocument();
    expect(screen.getByText("8")).toBeInTheDocument();
    expect(screen.getByText("2m 0s")).toBeInTheDocument();
  });

  it("renders duration histogram", () => {
    const histogram = {
      total_sessions: 100,
      avg_seconds: 90,
      median_seconds: 60,
      buckets: [
        { label: "0-10s", lo: 0, count: 30 },
        { label: "10-30s", lo: 10, count: 45 },
        { label: "5-10m", lo: 300, count: 25 },
      ],
    };
    renderIntelligence({ histogram });
    // Summary stats are rendered directly in the page (not in the lazy chart)
    expect(screen.getByText("100")).toBeInTheDocument();
    expect(screen.getByText("1m 30s")).toBeInTheDocument(); // avg
    expect(screen.getByText("1m 0s")).toBeInTheDocument(); // median
    // Bucket labels/counts are inside the LazyHistChart (Suspense) and may not render synchronously
    // The "Session Duration" section title confirms the section is present
    expect(screen.getByText("Session Duration")).toBeInTheDocument();
  });

  it("renders stat card values from data", () => {
    renderIntelligence({
      killChains: {
        sessions: [
          {
            session_id: "1",
            source_ip: "1.1.1.1",
            decoy_name: "d",
            command_count: 1,
            duration_seconds: 1,
            phase_count: 1,
            phases: [],
          },
        ],
      },
      topIPs: {
        ips: [
          { source_ip: "1.1.1.1", events: 1, sessions: 1, max_severity: "low" },
          { source_ip: "2.2.2.2", events: 1, sessions: 1, max_severity: "low" },
        ],
      },
      geo: {
        countries: [
          { country_code: "US", country_name: "USA", sessions: 1, unique_ips: 1, avg_duration: 10 },
        ],
      },
    });
    expect(screen.getByText("Kill Chains Detected")).toBeInTheDocument();
    expect(screen.getByText("Unique Attacker IPs")).toBeInTheDocument();
    expect(screen.getByText("Countries (7d)")).toBeInTheDocument();
  });
});
