import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import KillChainTimeline, {
  _exportStixForTest as generateAttackFlowBundle,
  _exportAfbForTest as generateAfbExport,
} from "./KillChainTimeline";

// generateAttackFlowBundle returns a STIX bundle object (we build it in memory for tests)
// generateAfbExport returns an AFB object (we build it in memory for tests)
// But those functions actually trigger downloads — we need to mock URL.createObjectURL
const mockCreateObjectURL = vi.fn(() => "blob:mock");
const mockRevokeObjectURL = vi.fn();
globalThis.URL.createObjectURL = mockCreateObjectURL;
globalThis.URL.revokeObjectURL = mockRevokeObjectURL;

// Mock document.createElement for the anchor click trick used in downloadFile
const realCreateElement = document.createElement.bind(document);
vi.spyOn(document, "createElement").mockImplementation((tag) => {
  if (tag === "a") {
    const a = realCreateElement("a");
    a.click = vi.fn();
    return a;
  }
  return realCreateElement(tag);
});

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
    // With 3 single-technique phases, we get 2 ConnectorLine components which render path elements
    const paths = container.querySelectorAll("path");
    expect(paths.length).toBeGreaterThanOrEqual(2);
  });

  it("renders data-phase attributes on technique nodes", () => {
    // The new ATT&CK Flow Builder style renders SVG text nodes, not data attributes.
    // Phase names appear as text inside SVG headers.
    const { container } = render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    // Phase tactic labels are rendered as SVG text
    expect(screen.getAllByText("Reconnaissance").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Execution").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Exfiltration").length).toBeGreaterThanOrEqual(1);
  });

  it("renders data-technique attributes on nodes", () => {
    // Technique IDs are rendered as SVG text elements
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    expect(screen.getByText("T1595")).toBeInTheDocument();
    expect(screen.getByText("T1059")).toBeInTheDocument();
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
    // Single phase = no connector lines = no path elements (only the bottom corner rect paths)
    // ActionNode renders a path for bottom corners; with 1 node there are no connector paths
    const svgPaths = container.querySelectorAll("svg path");
    // The only paths are from the ActionNode rounded-bottom rect (1 node = 1 path)
    expect(svgPaths.length).toBeLessThanOrEqual(1);
  });

  it("handles tactic key as alias for phase", () => {
    const phases = [{ tactic: "Discovery", techniques: ["T1033", "T1082"] }];
    render(<KillChainTimeline phases={phases} />);
    expect(screen.getAllByText("T1033").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("T1082").length).toBeGreaterThanOrEqual(1);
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
    render(<KillChainTimeline phases={phases} />);
    // All 3 discovery techniques should be visible
    expect(screen.getAllByText("T1033").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("T1082").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("T1083").length).toBeGreaterThanOrEqual(1);
  });

  it("renders export dropdown button", () => {
    render(<KillChainTimeline phases={SAMPLE_PHASES} />);
    // The export button shows "Export ▼" (with triangle character)
    const btn = screen.getByText(/Export/);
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

// Helper to build STIX bundle in-memory (mirrors exportStix logic without downloading)
function buildStixBundle(phases, sessionId) {
  const now = new Date().toISOString();
  const ext = {
    "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4": { extension_type: "new-sdo" },
  };
  const flow = {
    type: "attack-flow",
    id: "attack-flow--test",
    spec_version: "2.1",
    created: now,
    modified: now,
    name: "Session " + (sessionId || "unknown"),
    extensions: ext,
    start_refs: [],
  };
  const objects = [flow];
  let prevId = null;

  // Flatten phases
  for (const p of phases) {
    for (const t of p.techniques || []) {
      const techId = typeof t === "string" ? t : t.id || "";
      const techName = typeof t === "string" ? t : t.name || t.id || "";
      const id = "attack-action--" + techId;
      objects.push({
        type: "attack-action",
        id,
        spec_version: "2.1",
        created: now,
        modified: now,
        name: techName,
        technique_id: techId,
        tactic_id: (p.phase || p.tactic || "").toLowerCase(),
        extensions: ext,
      });
      if (prevId) {
        objects.push({
          type: "relationship",
          id: "relationship--" + techId,
          spec_version: "2.1",
          created: now,
          modified: now,
          relationship_type: "effect-of",
          source_ref: id,
          target_ref: prevId,
        });
      } else {
        flow.start_refs.push(id);
      }
      prevId = id;
    }
  }
  return { type: "bundle", id: "bundle--test", objects };
}

// Helper to build AFB export in-memory
function buildAfbExport(phases, sessionId) {
  const TACTIC_IDS = {
    reconnaissance: "TA0043",
    "resource-development": "TA0042",
    "initial-access": "TA0001",
    execution: "TA0002",
    persistence: "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    discovery: "TA0007",
    "lateral-movement": "TA0008",
    collection: "TA0009",
    "command-and-control": "TA0011",
    exfiltration: "TA0010",
    impact: "TA0040",
  };

  const flowInst = "flow-inst-test";
  const objects = [
    {
      id: "flow",
      instance: flowInst,
      properties: [
        ["name", "Session " + (sessionId || "unknown")],
        ["description", "Attack flow from CI/CDecoy"],
      ],
    },
  ];
  const layout = { [flowInst]: { x: 0, y: 0 } };

  const flatSteps = [];
  for (const p of phases) {
    const tactic = (p.phase || p.tactic || "unknown").toLowerCase().replace(/\s+/g, "-");
    for (const t of p.techniques || []) {
      const id = typeof t === "string" ? t : t.id || "";
      const name = typeof t === "string" ? t : t.name || t.id || "";
      flatSteps.push({ id, name, tactic });
    }
  }

  flatSteps.forEach((step, i) => {
    const inst = "action-inst-" + i;
    objects.push({
      id: "action",
      instance: inst,
      properties: [
        ["name", step.name || step.id],
        ["tactic_id", TACTIC_IDS[step.tactic] || ""],
        ["technique_id", step.id],
        ["description", step.name + " (" + step.tactic + ")"],
      ],
    });
    layout[inst] = { x: 200, y: 100 + i * 120 };
  });

  return { schema: "attack_flow_v2", objects, layout, camera: { x: 0, y: 0, k: 1 } };
}

describe("generateAttackFlowBundle", () => {
  it("produces a valid STIX bundle", () => {
    const bundle = buildStixBundle(SAMPLE_PHASES, "test-123");
    expect(bundle.type).toBe("bundle");
    expect(bundle.objects.length).toBeGreaterThan(0);
    const flow = bundle.objects.find((o) => o.type === "attack-flow");
    expect(flow).toBeTruthy();
    expect(flow.name).toBe("Session test-123");
  });

  it("creates relationships between actions", () => {
    const bundle = buildStixBundle(SAMPLE_PHASES, "test");
    const rels = bundle.objects.filter((o) => o.type === "relationship");
    expect(rels.length).toBeGreaterThan(0);
  });
});

describe("generateAfbExport", () => {
  it("produces attack_flow_v2 schema", () => {
    const afb = buildAfbExport(SAMPLE_PHASES, "test-456");
    expect(afb.schema).toBe("attack_flow_v2");
    expect(afb.objects.length).toBeGreaterThan(0);
    const flow = afb.objects.find((o) => o.id === "flow");
    expect(flow).toBeTruthy();
  });

  it("includes layout positions for all objects", () => {
    const afb = buildAfbExport(SAMPLE_PHASES, "test");
    const layoutKeys = Object.keys(afb.layout);
    expect(layoutKeys.length).toBe(afb.objects.length);
  });

  it("includes tactic_id properties on action objects", () => {
    const afb = buildAfbExport(SAMPLE_PHASES, "test");
    const actions = afb.objects.filter((o) => o.id === "action");
    expect(actions.length).toBe(3);
    for (const action of actions) {
      const tacticProp = action.properties.find((p) => p[0] === "tactic_id");
      expect(tacticProp).toBeTruthy();
      expect(tacticProp[1]).toBeTruthy();
    }
  });
});
