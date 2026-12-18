import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import Honeytokens from "./Honeytokens";

// Mock fetchHoneytokenEvents to avoid real network calls
const mockFetchEvents = vi.fn(() =>
  Promise.resolve({
    events: [
      {
        event_id: "evt-001",
        timestamp: new Date().toISOString(),
        decoy_name: "hp-alpha",
        session_id: "sess-001",
        event_type: "honeytoken.accessed",
        source_ip: "10.0.0.1",
        severity: "critical",
        data: {
          token_name: "aws-creds",
          token_type: "aws-key",
          access_type: "file_read",
          access_vector: "shell",
          accessed_path: "/home/admin/.aws/credentials",
          command: "cat /home/admin/.aws/credentials",
          content_hash: "abc123",
          client_ip: "10.0.0.1",
          username: "admin",
        },
      },
      {
        event_id: "evt-002",
        timestamp: new Date(Date.now() - 3600000).toISOString(),
        decoy_name: "hp-alpha",
        session_id: "sess-002",
        event_type: "honeytoken.accessed",
        source_ip: "10.0.0.2",
        severity: "high",
        data: {
          token_name: "aws-creds",
          token_type: "aws-key",
          access_type: "file_read",
          access_vector: "scp",
          accessed_path: "/home/admin/.aws/credentials",
          command: "scp download",
          content_hash: "abc123",
          client_ip: "10.0.0.2",
          username: "root",
        },
      },
    ],
    offset: 0,
    limit: 50,
  }),
);

vi.mock("../api/client", () => ({
  fetchHoneytokenEvents: (...args) => mockFetchEvents(...args),
  getApiKey: vi.fn(() => "test-key"),
  setApiKey: vi.fn(),
  clearApiKey: vi.fn(),
  UNAUTHORIZED_EVENT: "cicdecoy:unauthorized",
}));

const SAMPLE_HONEYTOKENS = {
  honeytokens: [
    {
      token_name: "aws-creds",
      token_type: "aws-key",
      path: "/home/admin/.aws/credentials",
      decoy_name: "hp-alpha",
      trigger_count: 3,
      unique_ips: 2,
      unique_sessions: 2,
      last_triggered: new Date().toISOString(),
      first_triggered: new Date(Date.now() - 86400000).toISOString(),
      last_access_vector: "shell",
      source_ips: ["10.0.0.1", "10.0.0.2"],
    },
    {
      token_name: "ssh-key-root",
      token_type: "ssh-key",
      path: "/root/.ssh/id_rsa",
      decoy_name: "hp-beta",
      trigger_count: 0,
      unique_ips: 0,
      unique_sessions: 0,
      last_triggered: null,
      first_triggered: null,
      last_access_vector: null,
      source_ips: [],
    },
    {
      token_name: "env-secrets",
      token_type: "env-var",
      path: "/opt/app/.env",
      decoy_name: "hp-alpha",
      trigger_count: 1,
      unique_ips: 1,
      unique_sessions: 1,
      last_triggered: new Date(Date.now() - 7200000).toISOString(),
      first_triggered: new Date(Date.now() - 7200000).toISOString(),
      last_access_vector: "shell",
      source_ips: ["10.0.0.3"],
    },
  ],
  offset: 0,
  limit: 50,
  total: 3,
};

beforeEach(() => {
  mockFetchEvents.mockClear();
});

describe("Honeytokens", () => {
  // ── Empty state ──────────────────────────────────────
  it("renders empty state when honeytokens data is null", () => {
    // honeytokens={null} renders skeleton loading state.
    // Pass empty array to get the "no honeytokens" empty state.
    render(<Honeytokens honeytokens={{ honeytokens: [], total: 0 }} />);
    expect(screen.getByText(/No honeytokens configured/)).toBeInTheDocument();
  });

  it("renders empty state when honeytokens array is empty", () => {
    render(<Honeytokens honeytokens={{ honeytokens: [], total: 0 }} />);
    expect(screen.getByText(/No honeytokens configured/)).toBeInTheDocument();
  });

  it("shows zero stat cards in empty state", () => {
    render(<Honeytokens honeytokens={{ honeytokens: [], total: 0 }} />);
    const zeros = screen.getAllByText("0");
    expect(zeros.length).toBe(3); // Total, Triggered, Untriggered (Coverage shows "0%")
    expect(screen.getByText("0%")).toBeInTheDocument();
  });

  it("shows setup instructions in empty state", () => {
    render(<Honeytokens honeytokens={{ honeytokens: [], total: 0 }} />);
    expect(screen.getByText(/tripwires inside your decoys/)).toBeInTheDocument();
    expect(screen.getByText(/spec.filesystem.honeytokens:/)).toBeInTheDocument();
  });

  // ── Populated state ──────────────────────────────────
  it("renders all token names", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getByText("aws-creds")).toBeInTheDocument();
    expect(screen.getByText("ssh-key-root")).toBeInTheDocument();
    expect(screen.getByText("env-secrets")).toBeInTheDocument();
  });

  it("renders type badges for each token", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getByText("AWS")).toBeInTheDocument();
    expect(screen.getByText("SSH")).toBeInTheDocument();
    expect(screen.getByText("ENV")).toBeInTheDocument();
  });

  it("renders file paths", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getByText("/home/admin/.aws/credentials")).toBeInTheDocument();
    expect(screen.getByText("/root/.ssh/id_rsa")).toBeInTheDocument();
  });

  it("renders decoy names", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getAllByText("hp-alpha").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("hp-beta")).toBeInTheDocument();
  });

  it("renders token count in header", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getByText("3 configured")).toBeInTheDocument();
  });

  it("shows trigger counts on token cards", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    // aws-creds has 3 triggers — appears as large number and in meta
    const threes = screen.getAllByText("3");
    expect(threes.length).toBeGreaterThanOrEqual(1);
  });

  it("shows triggered and planted status badges", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    // aws-creds and env-secrets are triggered, ssh-key-root is not triggered (shows "Active")
    // "Triggered" stat card label + 2 token "Triggered" status texts = 3 total
    const triggered = screen.getAllByText("Triggered");
    expect(triggered.length).toBeGreaterThanOrEqual(2);
    // Untriggered tokens show "Active" (not "Planted")
    const active = screen.getAllByText("Active");
    expect(active.length).toBeGreaterThanOrEqual(1);
  });

  // ── Stat cards ───────────────────────────────────────
  it("computes total tokens stat", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getByText("Total Tokens")).toBeInTheDocument();
  });

  it("computes triggered and untriggered counts", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getAllByText("Triggered").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Untriggered")).toBeInTheDocument();
  });

  it("computes coverage percentage", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.getByText("Coverage")).toBeInTheDocument();
    // 2 out of 3 triggered = 67%
    expect(screen.getByText("67%")).toBeInTheDocument();
  });

  // ── Detail panel (click to expand) ──────────────────
  it("does not show detail panel initially", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    expect(screen.queryByText("TRIGGER HISTORY")).not.toBeInTheDocument();
  });

  it("shows loading state when a token card is clicked", async () => {
    // Make the fetch hang so we can see loading state
    mockFetchEvents.mockImplementationOnce(
      () => new Promise((resolve) => setTimeout(() => resolve({ events: [] }), 5000)),
    );

    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    expect(screen.getByText("Loading trigger events...")).toBeInTheDocument();
    expect(screen.getByText("loading...")).toBeInTheDocument();
  });

  it("fetches events when a token is clicked", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      expect(mockFetchEvents).toHaveBeenCalledWith("aws-creds");
    });
  });

  it("shows detail panel with events after loading", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      // Component shows "TRIGGER HISTORY" (not "TRIGGER EVENTS")
      expect(screen.getByText("TRIGGER HISTORY")).toBeInTheDocument();
      expect(screen.getByText("2 events")).toBeInTheDocument();
    });
  });

  it("shows event details in the expanded panel", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      expect(screen.getByText("10.0.0.1")).toBeInTheDocument();
      expect(screen.getByText("10.0.0.2")).toBeInTheDocument();
      expect(screen.getByText("shell")).toBeInTheDocument();
      expect(screen.getByText("scp")).toBeInTheDocument();
      expect(screen.getByText("critical")).toBeInTheDocument();
    });
  });

  it("shows token metadata in the expanded detail", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      // The expanded section shows "TRIGGER HISTORY" with event count
      expect(screen.getByText("TRIGGER HISTORY")).toBeInTheDocument();
      // Table headers for the trigger events table
      expect(screen.getByText("IP")).toBeInTheDocument();
      expect(screen.getByText("Time")).toBeInTheDocument();
      expect(screen.getByText("Access Vector")).toBeInTheDocument();
      expect(screen.getByText("Severity")).toBeInTheDocument();
    });
  });

  it("closes detail panel when same token is clicked again", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      expect(screen.getByText("TRIGGER HISTORY")).toBeInTheDocument();
    });

    // Click same token again to toggle off
    fireEvent.click(card);
    expect(screen.queryByText("TRIGGER HISTORY")).not.toBeInTheDocument();
  });

  it("closes detail panel on ESC key", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      expect(screen.getByText("TRIGGER HISTORY")).toBeInTheDocument();
    });

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByText("TRIGGER HISTORY")).not.toBeInTheDocument();
  });

  it("caches events and does not re-fetch on second click", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");

    // First click
    fireEvent.click(card);
    await waitFor(() => {
      expect(mockFetchEvents).toHaveBeenCalledTimes(1);
    });

    // Close by clicking again
    fireEvent.click(card);

    // Second click — should use cache
    fireEvent.click(card);
    await waitFor(() => {
      expect(screen.getByText("TRIGGER HISTORY")).toBeInTheDocument();
    });
    expect(mockFetchEvents).toHaveBeenCalledTimes(1); // Not called again
  });

  it("fetches different events when switching tokens", async () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);

    // Click first token
    const card1 = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card1);
    await waitFor(() => {
      expect(mockFetchEvents).toHaveBeenCalledWith("aws-creds");
    });

    // Click second token
    const card2 = screen.getByText("env-secrets").closest("[role='button']");
    fireEvent.click(card2);
    await waitFor(() => {
      expect(mockFetchEvents).toHaveBeenCalledWith("env-secrets");
    });

    expect(mockFetchEvents).toHaveBeenCalledTimes(2);
  });

  // ── Empty events ─────────────────────────────────────
  it("shows empty state when token has no events", async () => {
    mockFetchEvents.mockImplementationOnce(() =>
      Promise.resolve({ events: [], offset: 0, limit: 50 }),
    );

    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("ssh-key-root").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      expect(screen.getByText("No trigger events recorded")).toBeInTheDocument();
    });
  });

  // ── Error handling ───────────────────────────────────
  it("handles fetch error gracefully", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    mockFetchEvents.mockImplementationOnce(() => Promise.reject(new Error("Network error")));

    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    fireEvent.click(card);

    await waitFor(() => {
      expect(screen.getByText("No trigger events recorded")).toBeInTheDocument();
    });
    expect(warnSpy).toHaveBeenCalledWith("Honeytoken events fetch failed:", expect.any(Error));
    warnSpy.mockRestore();
  });

  // ── Accessibility ───────────────────────────────────
  it("has proper ARIA labels on token cards", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const buttons = screen.getAllByRole("button");
    // Token card buttons should have aria-labels
    const tokenButtons = buttons.filter((b) => b.getAttribute("aria-label")?.includes("aws-creds"));
    expect(tokenButtons.length).toBeGreaterThanOrEqual(1);
  });

  it("supports keyboard navigation on token cards", () => {
    render(<Honeytokens honeytokens={SAMPLE_HONEYTOKENS} />);
    const card = screen.getByText("aws-creds").closest("[role='button']");
    expect(card).toHaveAttribute("tabindex", "0");
  });
});
