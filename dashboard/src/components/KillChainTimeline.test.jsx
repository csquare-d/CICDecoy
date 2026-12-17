import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import KillChainTimeline, {
  generateAttackFlowBundle,
  generateAfbExport,
} from "./KillChainTimeline";

const SAMPLE_PHASES = [
  { phase: "reconnaissance", techniques: [{ id: "T1595", name: "Active Scanning" }] },
  { phase: "execution", techniques: [{ id: "T1059", name: "Command Interpreter" }] },
  { phase: "exfiltration", techniques: [{ id: "T1041", name: "Exfil Over C2" }] },
];

describe("KillChainTimeline", () => {
  it("returns null when phases is empty", () => {
    const { container } = render(<KillChainTimeline phases={[]} />);
    expect(container.innerHTML).toBe("");
  });

  it("returns null when phases prop is omitted", () => {
    const { container } = render(<KillChainTimeline />);
    expect(container.innerHTML).toBe("");
  });

  it("renders technique IDs for all phases", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(screen.getByText("T1595")).toBeInTheDocument();
    expect(screen.getByText("T1059")).toBeInTheDocument();
    expect(screen.getByText("T1041")).toBeInTheDocument();
  });

  it("renders technique names", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(screen.getByText("Active Scanning")).toBeInTheDocument();
    expect(screen.getByText("Command Interpreter")).toBeInTheDocument();
    expect(screen.getByText("Exfil Over C2")).toBeInTheDocument();
  });

  it("renders an SVG element", () => {
    const { container } = render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(container.querySelector("svg")).toBeInTheDocument();
  });

  it("renders edges as path elements between rows", () => {
    const { container } = render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    const paths = container.querySelectorAll("path");
    expect(paths.length).toBe(2);
  });

  it("renders data-phase attributes on technique nodes", () => {
    const { container } = render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(container.querySelector("[data-phase='reconnaissance']")).toBeInTheDocument();
    expect(container.querySelector("[data-phase='execution']")).toBeInTheDocument();
    expect(container.querySelector("[data-phase='exfiltration']")).toBeInTheDocument();
  });

  it("renders data-technique attributes on nodes", () => {
    const { container } = render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(container.querySelector("[data-technique='T1595']")).toBeInTheDocument();
    expect(container.querySelector("[data-technique='T1059']")).toBeInTheDocument();
  });

  it("renders zoom controls in non-compact mode", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(screen.getByText("-")).toBeInTheDocument();
    expect(screen.getByText("+")).toBeInTheDocument();
    expect(screen.getByText("Reset")).toBeInTheDocument();
    expect(screen.getByText("100%")).toBeInTheDocument();
  });

  it("hides zoom controls in compact mode", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} compact />);
    expect(screen.queryByText("Reset")).not.toBeInTheDocument();
  });

  it("adjusts zoom percentage on button click", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    fireEvent.click(screen.getByText("+"));
    expect(screen.getByText("125%")).toBeInTheDocument();
    fireEvent.click(screen.getByText("-"));
    expect(screen.getByText("100%")).toBeInTheDocument();
  });

  it("renders a single phase without edges", () => {
    const phases = [{ phase: "discovery", techniques: [{ id: "T1033", name: "System Owner" }] }];
    const { container } = render(<KillChainTimeline phases={phases} />);
    const paths = container.querySelectorAll("path");
    expect(paths.length).toBe(0);
  });

  it("handles tactic key as alias for phase", () => {
    const phases = [{ tactic: "Discovery", techniques: ["T1033", "T1082"] }];
    const { container } = render(<KillChainTimeline phases={phases} />);
    expect(container.querySelector("[data-technique='T1033']")).toBeInTheDocument();
    expect(container.querySelector("[data-technique='T1082']")).toBeInTheDocument();
  });

  it("handles string techniques", () => {
    const phases = [{ phase: "discovery", techniques: ["T1033", "T1082"] }];
    render(<KillChainTimeline phases={phases} />);
    expect(screen.getAllByText("T1033").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("T1082").length).toBeGreaterThanOrEqual(1);
  });

  it("renders multiple techniques side by side in a row", () => {
    const phases = [
      { phase: "discovery", techniques: ["T1033", "T1082", "T1083"] },
      { phase: "credential-access", techniques: ["T1003.008"] },
    ];
    const { container } = render(<KillChainTimeline phases={phases} />);
    const discoveryNodes = container.querySelectorAll("[data-phase='discovery']");
    expect(discoveryNodes.length).toBe(3);
    const paths = container.querySelectorAll("path");
    expect(paths.length).toBe(3);
  });

  it("renders export dropdown button", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    const btn = screen.getByText(/Export ATT&CK Flow/);
    expect(btn).toBeInTheDocument();
  });

  it("shows full tactic labels", () => {
    const phases = [
      { phase: "credential-access", techniques: [{ id: "T1003", name: "OS Credential Dumping" }] },
      { phase: "command-and-control", techniques: [{ id: "T1071", name: "App Layer Protocol" }] },
    ];
    render(<KillChainTimeline phases={phases} />);
    expect(screen.getByText("Credential Access")).toBeInTheDocument();
    expect(screen.getByText("Command and Control")).toBeInTheDocument();
  });
});

describe("generateAttackFlowBundle", () => {
  it("produces a valid STIX bundle", () => {
    const bundle = generateAttackFlowBundle(SAMPLE_PHASES, "test-123");
    expect(bundle.type).toBe("bundle");
    expect(bundle.objects.length).toBeGreaterThan(0);
    const flow = bundle.objects.find((o) => o.type === "attack-flow");
    expect(flow).toBeTruthy();
    expect(flow.name).toBe("Session test-123");
  });

  it("creates relationships between actions", () => {
    const bundle = generateAttackFlowBundle(SAMPLE_PHASES, "test");
    const rels = bundle.objects.filter((o) => o.type === "relationship");
    expect(rels.length).toBeGreaterThan(0);
  });
});

describe("generateAfbExport", () => {
  it("produces attack_flow_v2 schema", () => {
    const afb = generateAfbExport(SAMPLE_PHASES, "test-456");
    expect(afb.schema).toBe("attack_flow_v2");
    expect(afb.objects.length).toBeGreaterThan(0);
    const flow = afb.objects.find((o) => o.id === "flow");
    expect(flow).toBeTruthy();
  });

  it("includes layout positions for all objects", () => {
    const afb = generateAfbExport(SAMPLE_PHASES, "test");
    const layoutKeys = Object.keys(afb.layout);
    expect(layoutKeys.length).toBe(afb.objects.length);
  });

  it("includes tactic_id properties on action objects", () => {
    const afb = generateAfbExport(SAMPLE_PHASES, "test");
    const actions = afb.objects.filter((o) => o.id === "action");
    expect(actions.length).toBe(3);
    for (const action of actions) {
      const tacticProp = action.properties.find((p) => p[0] === "tactic_id");
      expect(tacticProp).toBeTruthy();
      expect(tacticProp[1]).toBeTruthy();
    }
  });
});
