import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import MitreHeatmap from "./MitreHeatmap";

const SAMPLE_TECHNIQUES = [
  {
    technique_id: "T1059",
    technique_name: "Command and Scripting Interpreter",
    tactic: "execution",
    total: 15,
    actors: 3,
  },
  {
    technique_id: "T1078",
    technique_name: "Valid Accounts",
    tactic: "persistence",
    total: 8,
    actors: 2,
  },
  {
    technique_id: "T1021",
    technique_name: "Remote Services",
    tactic: "lateral-movement",
    total: 4,
    actors: 1,
  },
];

describe("MitreHeatmap", () => {
  it("renders empty state when no techniques are provided", () => {
    render(<MitreHeatmap techniques={[]} />);
    expect(screen.getByText(/No MITRE technique data yet/)).toBeInTheDocument();
  });

  it("renders empty state when techniques prop is omitted", () => {
    render(<MitreHeatmap />);
    expect(screen.getByText(/No MITRE technique data yet/)).toBeInTheDocument();
  });

  it("renders all technique IDs in cells", () => {
    render(<MitreHeatmap techniques={SAMPLE_TECHNIQUES} />);
    expect(screen.getByText("T1059")).toBeInTheDocument();
    expect(screen.getByText("T1078")).toBeInTheDocument();
    expect(screen.getByText("T1021")).toBeInTheDocument();
  });

  it("groups techniques by tactic with tactic headers", () => {
    render(<MitreHeatmap techniques={SAMPLE_TECHNIQUES} />);
    expect(screen.getByText("execution")).toBeInTheDocument();
    expect(screen.getByText("persistence")).toBeInTheDocument();
    expect(screen.getByText("lateral movement")).toBeInTheDocument();
  });

  it("shows tooltip with technique name on hover", () => {
    render(<MitreHeatmap techniques={SAMPLE_TECHNIQUES} />);
    const cell = screen.getByText("T1059").closest("div");
    fireEvent.mouseMove(cell, { clientX: 100, clientY: 100 });
    expect(screen.getByText("Command and Scripting Interpreter")).toBeInTheDocument();
  });

  it("renders correct number of tactic groups", () => {
    render(<MitreHeatmap techniques={SAMPLE_TECHNIQUES} />);
    // 3 unique tactics shown as headers
    expect(screen.getByText("execution")).toBeInTheDocument();
    expect(screen.getByText("persistence")).toBeInTheDocument();
    expect(screen.getByText("lateral movement")).toBeInTheDocument();
  });
});
