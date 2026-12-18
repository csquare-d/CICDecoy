import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Header from "./Header";

// Mock the API client to avoid real network calls
vi.mock("../api/client", () => ({
  injectTestEvent: vi.fn(() => Promise.resolve({})),
  injectTestSession: vi.fn(() => Promise.resolve({})),
  getApiKey: vi.fn(() => "test-key"),
  setApiKey: vi.fn(),
  clearApiKey: vi.fn(),
  UNAUTHORIZED_EVENT: "cicdecoy:unauthorized",
}));

function renderHeader(props = {}) {
  return render(
    <MemoryRouter initialEntries={["/"]}>
      <Header {...props} />
    </MemoryRouter>,
  );
}

describe("Header", () => {
  it("renders the CI/CDecoy brand text", () => {
    renderHeader();
    expect(screen.getByText("CI/CDecoy")).toBeInTheDocument();
  });

  it("renders all navigation links", () => {
    renderHeader();
    expect(screen.getByText("Overview")).toBeInTheDocument();
    expect(screen.getByText("Sessions")).toBeInTheDocument();
    expect(screen.getByText("Intelligence")).toBeInTheDocument();
    expect(screen.getByText("Honeytokens")).toBeInTheDocument();
    // The nav label is "Fleet" in the current component
    expect(screen.getByText("Fleet")).toBeInTheDocument();
  });

  it("renders nav links as anchors pointing to correct routes", () => {
    renderHeader();
    const overview = screen.getByText("Overview").closest("a");
    const sessions = screen.getByText("Sessions").closest("a");
    const intel = screen.getByText("Intelligence").closest("a");
    const honeytokens = screen.getByText("Honeytokens").closest("a");
    const fleet = screen.getByText("Fleet").closest("a");

    expect(overview).toHaveAttribute("href", "/");
    expect(sessions).toHaveAttribute("href", "/sessions");
    expect(intel).toHaveAttribute("href", "/intelligence");
    expect(honeytokens).toHaveAttribute("href", "/honeytokens");
    expect(fleet).toHaveAttribute("href", "/fleet");
  });

  it("renders Inject, x10, and Session action buttons", () => {
    renderHeader();
    // Actions are in a dropdown — open it first
    fireEvent.click(screen.getByText("Actions"));
    expect(screen.getByText("Inject event")).toBeInTheDocument();
    expect(screen.getByText("Inject x10")).toBeInTheDocument();
    expect(screen.getByText("Inject session")).toBeInTheDocument();
  });

  it("calls injectTestEvent when Inject button is clicked", async () => {
    const { injectTestEvent } = await import("../api/client");
    renderHeader();
    fireEvent.click(screen.getByText("Actions"));
    fireEvent.click(screen.getByText("Inject event"));
    expect(injectTestEvent).toHaveBeenCalled();
  });

  it("calls injectTestSession when Session button is clicked", async () => {
    const { injectTestSession } = await import("../api/client");
    renderHeader();
    fireEvent.click(screen.getByText("Actions"));
    fireEvent.click(screen.getByText("Inject session"));
    expect(injectTestSession).toHaveBeenCalled();
  });

  it("renders status dots for SSE, NATS, and DB", () => {
    const { container } = renderHeader();
    // 3 status dots — 7px round spans inside the status area
    const dots = Array.from(container.querySelectorAll("span")).filter(
      (el) => el.style.width === "7px" && el.style.borderRadius === "50%",
    );
    expect(dots.length).toBe(3);
  });

  it("highlights the active nav link based on current route", () => {
    render(
      <MemoryRouter initialEntries={["/sessions"]}>
        <Header stats={{}} />
      </MemoryRouter>,
    );
    const sessionsLink = screen.getByText("Sessions").closest("a");
    const overviewLink = screen.getByText("Overview").closest("a");
    expect(sessionsLink.style.borderBottom).toContain("var(--accent)");
    expect(overviewLink.style.borderBottom).toContain("transparent");
  });
});
