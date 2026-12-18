import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import DecoyFleet from "./DecoyFleet";

const SAMPLE_SESSIONS = {
  sessions: [
    {
      session_id: "s1",
      decoy_name: "honeypot-alpha",
      decoy_tier: 1,
      source_ip: "10.0.0.1",
      max_severity: "critical",
      last_activity: new Date().toISOString(),
      event_count: 5,
    },
    {
      session_id: "s2",
      decoy_name: "honeypot-alpha",
      decoy_tier: 1,
      source_ip: "10.0.0.2",
      max_severity: "high",
      last_activity: new Date().toISOString(),
      event_count: 3,
    },
    {
      session_id: "s3",
      decoy_name: "honeypot-beta",
      decoy_tier: 2,
      source_ip: "10.0.0.3",
      max_severity: "low",
      last_activity: new Date().toISOString(),
      event_count: 2,
    },
    {
      session_id: "s4",
      decoy_name: "honeypot-gamma",
      decoy_tier: 3,
      source_ip: "10.0.0.4",
      max_severity: "medium",
      last_activity: new Date().toISOString(),
      event_count: 4,
    },
  ],
};

describe("DecoyFleet", () => {
  // ── Page structure ──────────────────────────────────
  it("renders the page title", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    expect(screen.getByText("DECOY FLEET")).toBeInTheDocument();
  });

  it("renders fleet overview stat cards", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    // StatCard labels use CSS textTransform: uppercase — DOM text is in original case
    expect(screen.getByText("Total Decoys")).toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("Offline")).toBeInTheDocument();
    expect(screen.getByText("By Tier")).toBeInTheDocument();
  });

  it("renders filter buttons", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    expect(screen.getByText("All")).toBeInTheDocument();
    expect(screen.getByText("T1")).toBeInTheDocument();
    expect(screen.getByText("T2")).toBeInTheDocument();
    expect(screen.getByText("T3")).toBeInTheDocument();
  });

  // ── Decoy derivation ───────────────────────────────
  it("derives decoy entries from session data", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    expect(screen.getByText("honeypot-alpha")).toBeInTheDocument();
    expect(screen.getByText("honeypot-beta")).toBeInTheDocument();
    expect(screen.getByText("honeypot-gamma")).toBeInTheDocument();
  });

  it("aggregates session counts per decoy", () => {
    const { container } = render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    // honeypot-alpha has 2 sessions
    const cards = container.querySelectorAll("[role='article']");
    const alphaCard = Array.from(cards).find((c) => c.textContent.includes("honeypot-alpha"));
    expect(alphaCard).toBeTruthy();
    expect(alphaCard.textContent).toContain("2");
  });

  it("shows event counts on decoy cards", () => {
    const { container } = render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    // honeypot-alpha: 5 + 3 = 8 events
    const cards = container.querySelectorAll("[role='article']");
    const alphaCard = Array.from(cards).find((c) => c.textContent.includes("honeypot-alpha"));
    expect(alphaCard).toBeTruthy();
    expect(alphaCard.textContent).toContain("8");
  });

  // ── Filtering ──────────────────────────────────────
  it("filters by tier when T1 is clicked", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    fireEvent.click(screen.getByText("T1"));
    expect(screen.getByText("honeypot-alpha")).toBeInTheDocument();
    expect(screen.queryByText("honeypot-beta")).not.toBeInTheDocument();
    expect(screen.queryByText("honeypot-gamma")).not.toBeInTheDocument();
  });

  it("filters by tier when T2 is clicked", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    fireEvent.click(screen.getByText("T2"));
    expect(screen.queryByText("honeypot-alpha")).not.toBeInTheDocument();
    expect(screen.getByText("honeypot-beta")).toBeInTheDocument();
    expect(screen.queryByText("honeypot-gamma")).not.toBeInTheDocument();
  });

  it("filters by tier when T3 is clicked", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    fireEvent.click(screen.getByText("T3"));
    expect(screen.queryByText("honeypot-alpha")).not.toBeInTheDocument();
    expect(screen.queryByText("honeypot-beta")).not.toBeInTheDocument();
    expect(screen.getByText("honeypot-gamma")).toBeInTheDocument();
  });

  it("shows all decoys when All filter is clicked after filtering", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    fireEvent.click(screen.getByText("T1"));
    expect(screen.queryByText("honeypot-beta")).not.toBeInTheDocument();
    fireEvent.click(screen.getByText("All"));
    expect(screen.getByText("honeypot-alpha")).toBeInTheDocument();
    expect(screen.getByText("honeypot-beta")).toBeInTheDocument();
    expect(screen.getByText("honeypot-gamma")).toBeInTheDocument();
  });

  // ── Empty states ──────────────────────────────────
  it("shows empty state when no sessions provided", () => {
    // sessions={null} triggers skeleton loading state; pass empty sessions to get the empty state
    render(<DecoyFleet sessions={{ sessions: [] }} stats={{}} />);
    expect(screen.getByText("No decoys deployed")).toBeInTheDocument();
  });

  it("shows filter empty state when filtered tier has no decoys", () => {
    const sessions = {
      sessions: [
        {
          session_id: "s1",
          decoy_name: "hp",
          decoy_tier: 1,
          max_severity: "low",
          last_activity: new Date().toISOString(),
        },
      ],
    };
    render(<DecoyFleet sessions={sessions} stats={{}} />);
    fireEvent.click(screen.getByText("T3"));
    expect(screen.getByText("No decoys match this filter")).toBeInTheDocument();
  });

  // ── Components ──────────────────────────────────────
  it("renders TierBadge for each decoy", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    expect(screen.getByText("T1 BEACON")).toBeInTheDocument();
    expect(screen.getByText("T2 SCRIPTED")).toBeInTheDocument();
    // Tier 3 label is "DECEPTION ENV" in the current component
    expect(screen.getByText("T3 DECEPTION ENV")).toBeInTheDocument();
  });

  it("renders StatusIndicator for each decoy", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    // DecoyCard renders status as "active", "stale", or "offline" (lowercase)
    // All test sessions have recent last_activity, so they should be "active"
    const actives = screen.getAllByText("active");
    expect(actives.length).toBe(3);
  });

  it("renders type badges on decoy cards", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    const sshBadges = screen.getAllByText("SSH");
    expect(sshBadges.length).toBe(3);
  });

  it("shows last activity time on cards", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    // All sessions have recent activity, should show relative times
    const agoTexts = screen.getAllByText(/ago/);
    expect(agoTexts.length).toBeGreaterThanOrEqual(3);
  });

  // ── Accessibility ──────────────────────────────────
  it("has proper ARIA labels on decoy cards", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    const articles = screen.getAllByRole("article");
    expect(articles.length).toBe(3);
    expect(articles[0]).toHaveAttribute("aria-label");
  });

  it("has ARIA labels on filter buttons", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    const tabs = screen.getAllByRole("tab");
    expect(tabs.length).toBe(4);
  });

  it("renders decoy cards for each unique decoy", () => {
    render(<DecoyFleet sessions={SAMPLE_SESSIONS} stats={{}} />);
    const cards = screen.getAllByRole("article");
    expect(cards.length).toBe(3);
  });
});
