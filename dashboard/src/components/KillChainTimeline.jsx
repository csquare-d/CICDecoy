import { useState, useMemo } from "react";

const TACTIC_LABELS = {
  reconnaissance: "Reconnaissance",
  "resource-development": "Resource Development",
  "initial-access": "Initial Access",
  execution: "Execution",
  persistence: "Persistence",
  "privilege-escalation": "Privilege Escalation",
  "defense-evasion": "Defense Evasion",
  "credential-access": "Credential Access",
  discovery: "Discovery",
  "lateral-movement": "Lateral Movement",
  collection: "Collection",
  "command-and-control": "Command and Control",
  exfiltration: "Exfiltration",
  impact: "Impact",
};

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

const TACTIC_COLORS = {
  reconnaissance: "#5286e7",
  "resource-development": "#5286e7",
  "initial-access": "#5286e7",
  execution: "#5286e7",
  persistence: "#5286e7",
  "privilege-escalation": "#5286e7",
  "defense-evasion": "#5286e7",
  "credential-access": "#5286e7",
  discovery: "#5286e7",
  "lateral-movement": "#5286e7",
  collection: "#5286e7",
  "command-and-control": "#5286e7",
  exfiltration: "#5286e7",
  impact: "#5286e7",
};

const TECHNIQUE_DESC = {
  "T1003.008": "Obtain credentials from /etc/shadow or /etc/passwd",
  T1016: "Gather system network configuration details",
  T1033: "Identify the primary user or current session owner",
  T1046: "Scan for open ports and running services on remote hosts",
  T1048: "Exfiltrate data over a protocol other than C2 channel",
  T1049: "Enumerate current network connections and listening ports",
  T1057: "List running processes to identify software and services",
  T1059: "Execute commands via a scripting interpreter",
  "T1059.004": "Execute commands through a Unix shell",
  "T1059.007": "Execute malicious JavaScript or similar code",
  "T1070.004": "Delete files to remove forensic evidence",
  "T1071.001": "Communicate using standard web protocols (HTTP/S)",
  T1078: "Use legitimate credentials to access systems",
  T1082: "Gather OS version, hostname, architecture, and hardware info",
  T1083: "Enumerate files and directories on the filesystem",
  T1087: "Enumerate user accounts on a system or domain",
  T1105: "Transfer tools or files from an external system",
  T1190: "Exploit a public-facing application for initial access",
  T1518: "Discover installed software and package versions",
  "T1547.006": "Load a kernel module for persistence or privilege escalation",
  "T1552.001": "Search for credentials stored in files",
  "T1552.004": "Search for private keys and certificates",
  "T1552.005": "Search for credentials in cloud instance metadata",
  T1027: "Encode, encrypt, or obfuscate payloads to evade detection",
  T1090: "Route traffic through a proxy to conceal origin",
};

function normalize(phases) {
  if (!phases || !Array.isArray(phases)) return [];
  const all = [];
  for (const p of phases) {
    const tactic = (p.phase || p.tactic || "unknown").toLowerCase().replace(/\s+/g, "-");
    for (const t of p.techniques || []) {
      const tech =
        typeof t === "string"
          ? { id: t, name: t }
          : { id: t.id || t.technique_id || "", name: t.name || t.technique_name || t.id || "" };
      all.push({ ...tech, tactic, desc: TECHNIQUE_DESC[tech.id] || "" });
    }
  }
  return all;
}

function uuid() {
  if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
}

function downloadFile(content, filename) {
  const blob = new Blob([content], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function exportAfb(flatSteps, sessionId) {
  const flowInst = uuid();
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
  const instances = [];

  flatSteps.forEach((step, i) => {
    const inst = uuid();
    instances.push(inst);
    objects.push({
      id: "action",
      instance: inst,
      properties: [
        ["name", step.name || step.id],
        ["tactic_id", TACTIC_IDS[step.tactic] || ""],
        ["technique_id", step.id],
        [
          "description",
          (step.name || step.id) + " (" + (TACTIC_LABELS[step.tactic] || step.tactic) + ")",
        ],
      ],
    });
    layout[inst] = { x: 200, y: 100 + i * 120 };
  });

  for (let i = 0; i < instances.length - 1; i++) {
    const lineInst = uuid();
    objects.push({
      id: "dynamic_line",
      instance: lineInst,
      source: instances[i],
      target: instances[i + 1],
      handles: [],
    });
    layout[lineInst] = { x: 0, y: 0 };
  }

  downloadFile(
    JSON.stringify(
      { schema: "attack_flow_v2", objects, layout, camera: { x: 0, y: 0, k: 1 } },
      null,
      2,
    ),
    "attack-flow-" + (sessionId || "session") + ".afb",
  );
}

function exportStix(flatSteps, sessionId) {
  const now = new Date().toISOString();
  const ext = {
    "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4": { extension_type: "new-sdo" },
  };
  const flow = {
    type: "attack-flow",
    id: "attack-flow--" + uuid(),
    spec_version: "2.1",
    created: now,
    modified: now,
    name: "Session " + (sessionId || "unknown"),
    extensions: ext,
    start_refs: [],
  };
  const objects = [flow];
  let prevId = null;

  for (const step of flatSteps) {
    const id = "attack-action--" + uuid();
    objects.push({
      type: "attack-action",
      id,
      spec_version: "2.1",
      created: now,
      modified: now,
      name: step.name || step.id,
      technique_id: step.id,
      tactic_id: step.tactic,
      extensions: ext,
    });
    if (prevId) {
      objects.push({
        type: "relationship",
        id: "relationship--" + uuid(),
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

  downloadFile(
    JSON.stringify({ type: "bundle", id: "bundle--" + uuid(), objects }, null, 2),
    "attack-flow-" + (sessionId || "session") + ".json",
  );
}

const NODE_W = 260;
const HEAD_H = 32;
const FIELD_H = 20;
const BODY_PAD = 10;
const LINE_GAP = 48;
const NODE_GAP_X = 20;
const PAD = 40;
const LINE_COLOR = "#5286e7";
const LINE_W = 2;
const ARROW_SIZE = 10;
const BORDER_R = 5;
const SHADOW_ID = "af-shadow";

function measureNode(step, compact) {
  let fieldCount = 0;
  if (step.id) fieldCount++;
  if (step.name && step.name !== step.id) fieldCount++;
  if (step.desc && !compact) fieldCount++;
  const bodyH = BODY_PAD * 2 + fieldCount * FIELD_H;
  return HEAD_H + bodyH;
}

function buildSteps(phases, events) {
  if (events && Array.isArray(events) && events.length > 0) {
    const seen = new Set();
    const steps = [];
    const sorted = [...events].sort((a, b) => (a.timestamp || "").localeCompare(b.timestamp || ""));
    for (const e of sorted) {
      for (const t of e.mitre_techniques || []) {
        const tid = typeof t === "string" ? t : t.technique_id || t.id || "";
        if (!tid || seen.has(tid)) continue;
        seen.add(tid);
        const tactic = typeof t === "string" ? "" : t.tactic || "";
        const name = typeof t === "string" ? tid : t.technique_name || t.name || tid;
        steps.push({ id: tid, name, tactic, desc: TECHNIQUE_DESC[tid] || "" });
      }
    }
    return steps;
  }

  if (!phases || !Array.isArray(phases)) return [];
  const seen = new Set();
  const steps = [];
  for (const p of phases) {
    const tactic = (p.phase || p.tactic || "unknown").toLowerCase().replace(/\s+/g, "-");
    for (const t of p.techniques || []) {
      const tech =
        typeof t === "string"
          ? { id: t, name: t }
          : { id: t.id || t.technique_id || "", name: t.name || t.technique_name || t.id || "" };
      if (seen.has(tech.id)) continue;
      seen.add(tech.id);
      steps.push({ ...tech, tactic, desc: TECHNIQUE_DESC[tech.id] || "" });
    }
  }
  return steps;
}

function groupByTactic(steps) {
  const groups = [];
  let current = null;
  for (const step of steps) {
    if (!current || current.tactic !== step.tactic) {
      current = { tactic: step.tactic, steps: [] };
      groups.push(current);
    }
    current.steps.push(step);
  }
  return groups;
}

function ActionNode({ step, x, y, w, compact }) {
  const tacticLabel = TACTIC_LABELS[step.tactic] || step.tactic || "Action";
  const headerColor = TACTIC_COLORS[step.tactic] || "#5286e7";

  const fields = [];
  if (step.id) fields.push({ label: "technique_id", value: step.id });
  if (step.name && step.name !== step.id) fields.push({ label: "name", value: step.name });
  if (step.desc && !compact)
    fields.push({
      label: "description",
      value: step.desc.length > 40 ? step.desc.slice(0, 40) + "..." : step.desc,
    });

  const bodyH = BODY_PAD * 2 + fields.length * FIELD_H;
  const totalH = HEAD_H + bodyH;

  return (
    <g filter={`url(#${SHADOW_ID})`}>
      <rect
        x={x}
        y={y}
        width={w}
        height={totalH}
        rx={BORDER_R}
        ry={BORDER_R}
        fill={headerColor}
        stroke={headerColor}
        strokeWidth={1}
      />
      <rect
        x={x}
        y={y + HEAD_H}
        width={w}
        height={bodyH}
        rx={0}
        ry={0}
        fill="var(--af-body, #ededed)"
        stroke="var(--af-body-stroke, #b8b8b8)"
        strokeWidth={1}
      />
      <rect
        x={x}
        y={y + totalH - BORDER_R}
        width={w}
        height={BORDER_R}
        fill="var(--af-body, #ededed)"
      />
      <rect
        x={x + w - BORDER_R}
        y={y + totalH - BORDER_R}
        width={BORDER_R}
        height={BORDER_R}
        fill="var(--af-body, #ededed)"
      />
      <path
        d={`M${x},${y + totalH - BORDER_R} Q${x},${y + totalH} ${x + BORDER_R},${y + totalH} L${x + w - BORDER_R},${y + totalH} Q${x + w},${y + totalH} ${x + w},${y + totalH - BORDER_R}`}
        fill="var(--af-body, #ededed)"
        stroke="var(--af-body-stroke, #b8b8b8)"
        strokeWidth={1}
      />

      <text
        x={x + 12}
        y={y + 13}
        style={{
          fontSize: 8,
          fontWeight: 600,
          fontFamily: "var(--mono)",
          fill: "rgba(255,255,255,0.7)",
          letterSpacing: "0.05em",
        }}
      >
        action
      </text>
      <text
        x={x + 12}
        y={y + 25}
        style={{ fontSize: 11, fontWeight: 700, fontFamily: "var(--sans)", fill: "#ffffff" }}
      >
        {tacticLabel}
      </text>

      {fields.map((f, fi) => {
        const fy = y + HEAD_H + BODY_PAD + fi * FIELD_H;
        return (
          <g key={fi}>
            <text
              x={x + 12}
              y={fy + 8}
              style={{
                fontSize: 7.5,
                fontWeight: 600,
                fontFamily: "var(--sans)",
                fill: "var(--af-field-label, #808080)",
              }}
            >
              {f.label}
            </text>
            <text
              x={x + 12}
              y={fy + 18}
              style={{
                fontSize: 10,
                fontFamily: "var(--sans)",
                fill: "var(--af-field-value, #525252)",
              }}
            >
              {f.value}
            </text>
          </g>
        );
      })}
    </g>
  );
}

function ConnectorLine({ x1, y1, x2, y2, horizontal }) {
  const r = 12;

  if (horizontal) {
    if (Math.abs(y1 - y2) < 1) {
      return (
        <g>
          <line
            x1={x1}
            y1={y1}
            x2={x2 - ARROW_SIZE}
            y2={y2}
            stroke={LINE_COLOR}
            strokeWidth={LINE_W}
            fill="none"
          />
          <polygon
            points={`${x2 - ARROW_SIZE},${y2 - ARROW_SIZE / 2} ${x2 - ARROW_SIZE},${y2 + ARROW_SIZE / 2} ${x2},${y2}`}
            fill={LINE_COLOR}
          />
        </g>
      );
    }
    const midX = x1 + (x2 - x1) / 2;
    const dy = y2 > y1 ? 1 : -1;
    const cr = Math.min(r, Math.abs(y2 - y1) / 4, Math.abs(x2 - x1) / 4);
    const path = [
      `M${x1},${y1}`,
      `L${midX - cr},${y1}`,
      `Q${midX},${y1} ${midX},${y1 + dy * cr}`,
      `L${midX},${y2 - dy * cr}`,
      `Q${midX},${y2} ${midX + cr},${y2}`,
      `L${x2 - ARROW_SIZE},${y2}`,
    ].join(" ");
    return (
      <g>
        <path d={path} stroke={LINE_COLOR} strokeWidth={LINE_W} fill="none" />
        <polygon
          points={`${x2 - ARROW_SIZE},${y2 - ARROW_SIZE / 2} ${x2 - ARROW_SIZE},${y2 + ARROW_SIZE / 2} ${x2},${y2}`}
          fill={LINE_COLOR}
        />
      </g>
    );
  }

  if (Math.abs(x1 - x2) < 1) {
    return (
      <g>
        <line
          x1={x1}
          y1={y1}
          x2={x2}
          y2={y2 - ARROW_SIZE}
          stroke={LINE_COLOR}
          strokeWidth={LINE_W}
          fill="none"
        />
        <polygon
          points={`${x2 - ARROW_SIZE / 2},${y2 - ARROW_SIZE} ${x2 + ARROW_SIZE / 2},${y2 - ARROW_SIZE} ${x2},${y2}`}
          fill={LINE_COLOR}
        />
      </g>
    );
  }

  const dx = x2 > x1 ? 1 : -1;
  const midY = y1 + (y2 - y1) / 2;
  const cr = Math.min(r, Math.abs(y2 - y1) / 4, Math.abs(x2 - x1) / 2);
  const path = [
    `M${x1},${y1}`,
    `L${x1},${midY - cr}`,
    `Q${x1},${midY} ${x1 + dx * cr},${midY}`,
    `L${x2 - dx * cr},${midY}`,
    `Q${x2},${midY} ${x2},${midY + cr}`,
    `L${x2},${y2 - ARROW_SIZE}`,
  ].join(" ");

  return (
    <g>
      <path d={path} stroke={LINE_COLOR} strokeWidth={LINE_W} fill="none" />
      <polygon
        points={`${x2 - ARROW_SIZE / 2},${y2 - ARROW_SIZE} ${x2 + ARROW_SIZE / 2},${y2 - ARROW_SIZE} ${x2},${y2}`}
        fill={LINE_COLOR}
      />
    </g>
  );
}

function FanLine({ x1, y1, x2, y2 }) {
  const r = 12;
  if (Math.abs(x1 - x2) < 1) {
    return (
      <line x1={x1} y1={y1} x2={x2} y2={y2} stroke={LINE_COLOR} strokeWidth={LINE_W} fill="none" />
    );
  }
  const midY = y1 + (y2 - y1) / 2;
  const dx = x2 > x1 ? 1 : -1;
  const cr = Math.min(r, Math.abs(y2 - y1) / 4, Math.abs(x2 - x1) / 2);
  const path = [
    `M${x1},${y1}`,
    `L${x1},${midY - cr}`,
    `Q${x1},${midY} ${x1 + dx * cr},${midY}`,
    `L${x2 - dx * cr},${midY}`,
    `Q${x2},${midY} ${x2},${midY + cr}`,
    `L${x2},${y2}`,
  ].join(" ");
  return <path d={path} stroke={LINE_COLOR} strokeWidth={LINE_W} fill="none" />;
}

function FanLineH({ x1, y1, x2, y2 }) {
  const r = 12;
  if (Math.abs(y1 - y2) < 1) {
    return (
      <line x1={x1} y1={y1} x2={x2} y2={y2} stroke={LINE_COLOR} strokeWidth={LINE_W} fill="none" />
    );
  }
  const midX = x1 + (x2 - x1) / 2;
  const dy = y2 > y1 ? 1 : -1;
  const cr = Math.min(r, Math.abs(y2 - y1) / 4, Math.abs(x2 - x1) / 4);
  const path = [
    `M${x1},${y1}`,
    `L${midX - cr},${y1}`,
    `Q${midX},${y1} ${midX},${y1 + dy * cr}`,
    `L${midX},${y2 - dy * cr}`,
    `Q${midX},${y2} ${midX + cr},${y2}`,
    `L${x2},${y2}`,
  ].join(" ");
  return <path d={path} stroke={LINE_COLOR} strokeWidth={LINE_W} fill="none" />;
}

function ArrowDown({ x, y }) {
  return (
    <polygon
      points={`${x - ARROW_SIZE / 2},${y - ARROW_SIZE} ${x + ARROW_SIZE / 2},${y - ARROW_SIZE} ${x},${y}`}
      fill={LINE_COLOR}
    />
  );
}

function ArrowRight({ x, y }) {
  return (
    <polygon
      points={`${x - ARROW_SIZE},${y - ARROW_SIZE / 2} ${x - ARROW_SIZE},${y + ARROW_SIZE / 2} ${x},${y}`}
      fill={LINE_COLOR}
    />
  );
}

const H_LINE_GAP = 56;

export default function KillChainTimeline({
  phases = [],
  events = [],
  compact = false,
  sessionId,
}) {
  const [zoom, setZoom] = useState(1);
  const [exportOpen, setExportOpen] = useState(false);
  const [horizontal, setHorizontal] = useState(false);

  const steps = useMemo(() => buildSteps(phases, events), [phases, events]);
  const groups = useMemo(() => groupByTactic(steps), [steps]);

  if (steps.length === 0) return null;

  const nodeLayouts = [];
  const lines = [];
  let totalW, totalH;

  if (!horizontal) {
    let curY = PAD;
    let maxW = 0;

    for (const group of groups) {
      const count = group.steps.length;
      const rowW = count * NODE_W + (count - 1) * NODE_GAP_X;
      if (rowW > maxW) maxW = rowW;
      const rowH = Math.max(...group.steps.map((s) => measureNode(s, compact)));

      const groupNodes = group.steps.map((step, j) => {
        const h = measureNode(step, compact);
        return { step, h, groupIdx: nodeLayouts.length, localIdx: j };
      });

      const startX = PAD;
      for (let j = 0; j < groupNodes.length; j++) {
        const nx = startX + j * (NODE_W + NODE_GAP_X);
        const ny = curY;
        groupNodes[j].x = nx;
        groupNodes[j].y = ny;
      }

      nodeLayouts.push({ nodes: groupNodes, y: curY, rowH, tactic: group.tactic });
      curY += rowH + LINE_GAP;
    }

    totalW = maxW + PAD * 2;
    totalH = curY - LINE_GAP + PAD;

    const centerX = totalW / 2;
    for (const gl of nodeLayouts) {
      const rowW = gl.nodes.length * NODE_W + (gl.nodes.length - 1) * NODE_GAP_X;
      const offsetX = centerX - rowW / 2;
      for (const n of gl.nodes) {
        n.x = offsetX + n.localIdx * (NODE_W + NODE_GAP_X);
      }
    }

    for (let gi = 0; gi < nodeLayouts.length - 1; gi++) {
      const srcGroup = nodeLayouts[gi];
      const dstGroup = nodeLayouts[gi + 1];
      const srcNodes = srcGroup.nodes;
      const dstNodes = dstGroup.nodes;

      if (srcNodes.length === 1 && dstNodes.length === 1) {
        const sn = srcNodes[0];
        const dn = dstNodes[0];
        lines.push({
          type: "connector",
          x1: sn.x + NODE_W / 2,
          y1: sn.y + sn.h,
          x2: dn.x + NODE_W / 2,
          y2: dn.y,
        });
      } else {
        const srcCenterX = srcNodes.reduce((s, n) => s + n.x + NODE_W / 2, 0) / srcNodes.length;
        const dstCenterX = dstNodes.reduce((s, n) => s + n.x + NODE_W / 2, 0) / dstNodes.length;
        const junctionSrcY = srcGroup.y + srcGroup.rowH + LINE_GAP * 0.3;
        const junctionDstY = dstGroup.y - LINE_GAP * 0.3;
        const junctionX = (srcCenterX + dstCenterX) / 2;

        for (const sn of srcNodes) {
          lines.push({
            type: "fan",
            x1: sn.x + NODE_W / 2,
            y1: sn.y + sn.h,
            x2: junctionX,
            y2: junctionSrcY,
          });
        }

        lines.push({
          type: "trunk",
          x1: junctionX,
          y1: junctionSrcY,
          x2: junctionX,
          y2: junctionDstY,
        });

        for (const dn of dstNodes) {
          lines.push({
            type: "fan",
            x1: junctionX,
            y1: junctionDstY,
            x2: dn.x + NODE_W / 2,
            y2: dn.y - ARROW_SIZE,
          });
          lines.push({ type: "arrow-down", x: dn.x + NODE_W / 2, y: dn.y });
        }
      }
    }
  } else {
    let curX = PAD;
    let maxH = 0;

    for (const group of groups) {
      const count = group.steps.length;
      const colH = count * measureNode(group.steps[0], compact) + (count - 1) * NODE_GAP_X;
      if (colH > maxH) maxH = colH;
      const colW = NODE_W;

      const groupNodes = group.steps.map((step, j) => {
        const h = measureNode(step, compact);
        return { step, h, groupIdx: nodeLayouts.length, localIdx: j };
      });

      for (let j = 0; j < groupNodes.length; j++) {
        const ny = PAD + j * (groupNodes[j].h + NODE_GAP_X);
        groupNodes[j].x = curX;
        groupNodes[j].y = ny;
      }

      nodeLayouts.push({ nodes: groupNodes, x: curX, colW, tactic: group.tactic });
      curX += colW + H_LINE_GAP;
    }

    totalW = curX - H_LINE_GAP + PAD;
    totalH = maxH + PAD * 2;

    const centerY = totalH / 2;
    for (const gl of nodeLayouts) {
      const nodes = gl.nodes;
      const colH = nodes.reduce((s, n) => s + n.h, 0) + (nodes.length - 1) * NODE_GAP_X;
      const offsetY = centerY - colH / 2;
      let cy = offsetY;
      for (const n of nodes) {
        n.y = cy;
        cy += n.h + NODE_GAP_X;
      }
    }

    for (let gi = 0; gi < nodeLayouts.length - 1; gi++) {
      const srcGroup = nodeLayouts[gi];
      const dstGroup = nodeLayouts[gi + 1];
      const srcNodes = srcGroup.nodes;
      const dstNodes = dstGroup.nodes;

      if (srcNodes.length === 1 && dstNodes.length === 1) {
        const sn = srcNodes[0];
        const dn = dstNodes[0];
        lines.push({
          type: "connector-h",
          x1: sn.x + NODE_W,
          y1: sn.y + sn.h / 2,
          x2: dn.x,
          y2: dn.y + dn.h / 2,
        });
      } else {
        const srcCenterY = srcNodes.reduce((s, n) => s + n.y + n.h / 2, 0) / srcNodes.length;
        const dstCenterY = dstNodes.reduce((s, n) => s + n.y + n.h / 2, 0) / dstNodes.length;
        const junctionSrcX = srcGroup.x + NODE_W + H_LINE_GAP * 0.3;
        const junctionDstX = dstGroup.x - H_LINE_GAP * 0.3;
        const junctionY = (srcCenterY + dstCenterY) / 2;

        for (const sn of srcNodes) {
          lines.push({
            type: "fan-h",
            x1: sn.x + NODE_W,
            y1: sn.y + sn.h / 2,
            x2: junctionSrcX,
            y2: junctionY,
          });
        }

        lines.push({
          type: "trunk-h",
          x1: junctionSrcX,
          y1: junctionY,
          x2: junctionDstX,
          y2: junctionY,
        });

        for (const dn of dstNodes) {
          lines.push({
            type: "fan-h",
            x1: junctionDstX,
            y1: junctionY,
            x2: dn.x - ARROW_SIZE,
            y2: dn.y + dn.h / 2,
          });
          lines.push({ type: "arrow-right", x: dn.x, y: dn.y + dn.h / 2 });
        }
      }
    }
  }

  const allNodes = nodeLayouts.flatMap((gl) => gl.nodes);
  const flatSteps = allNodes.map((n) => n.step);

  const btnStyle = {
    fontFamily: "var(--sans)",
    fontSize: 11,
    fontWeight: 500,
    padding: "4px 10px",
    borderRadius: 4,
    cursor: "pointer",
    border: "1px solid var(--border)",
    background: "transparent",
    color: "var(--text-dim)",
    lineHeight: 1,
  };
  const btnActive = {
    ...btnStyle,
    border: "1px solid var(--accent)",
    color: "var(--accent)",
    background: "rgba(37, 99, 235, 0.08)",
  };

  return (
    <div>
      {!compact && (
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 8,
            flexWrap: "wrap",
            gap: 6,
          }}
        >
          <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
            <button
              onClick={() => setHorizontal(false)}
              style={!horizontal ? btnActive : btnStyle}
              title="Vertical layout"
            >
              <svg width="14" height="14" viewBox="0 0 14 14" style={{ display: "block" }}>
                <rect x="4" y="0" width="6" height="4" rx="1" fill="currentColor" />
                <rect x="4" y="10" width="6" height="4" rx="1" fill="currentColor" />
                <line x1="7" y1="4" x2="7" y2="10" stroke="currentColor" strokeWidth="1.5" />
                <polygon points="5.5,8.5 8.5,8.5 7,10.5" fill="currentColor" />
              </svg>
            </button>
            <button
              onClick={() => setHorizontal(true)}
              style={horizontal ? btnActive : btnStyle}
              title="Horizontal layout"
            >
              <svg width="14" height="14" viewBox="0 0 14 14" style={{ display: "block" }}>
                <rect x="0" y="4" width="4" height="6" rx="1" fill="currentColor" />
                <rect x="10" y="4" width="4" height="6" rx="1" fill="currentColor" />
                <line x1="4" y1="7" x2="10" y2="7" stroke="currentColor" strokeWidth="1.5" />
                <polygon points="8.5,5.5 8.5,8.5 10.5,7" fill="currentColor" />
              </svg>
            </button>
            <span style={{ width: 1, height: 16, background: "var(--border)", margin: "0 4px" }} />
            <button onClick={() => setZoom((z) => Math.max(0.25, z - 0.25))} style={btnStyle}>
              -
            </button>
            <span
              style={{
                fontSize: 11,
                color: "var(--text-muted)",
                minWidth: 40,
                textAlign: "center",
              }}
            >
              {Math.round(zoom * 100)}%
            </span>
            <button onClick={() => setZoom((z) => Math.min(3, z + 0.25))} style={btnStyle}>
              +
            </button>
            <button onClick={() => setZoom(1)} style={{ ...btnStyle, marginLeft: 4 }}>
              Reset
            </button>
          </div>
          <div style={{ position: "relative" }}>
            <button onClick={() => setExportOpen(!exportOpen)} style={btnStyle}>
              Export {exportOpen ? "\u25B2" : "\u25BC"}
            </button>
            {exportOpen && (
              <div
                style={{
                  position: "absolute",
                  top: "calc(100% + 4px)",
                  right: 0,
                  minWidth: 200,
                  background: "var(--bg-panel)",
                  border: "1px solid var(--border)",
                  borderRadius: 6,
                  boxShadow: "var(--panel-shadow-lg)",
                  zIndex: 10,
                  padding: "4px 0",
                }}
              >
                <button
                  onClick={() => {
                    exportAfb(flatSteps, sessionId);
                    setExportOpen(false);
                  }}
                  style={{
                    ...btnStyle,
                    display: "block",
                    width: "100%",
                    textAlign: "left",
                    border: "none",
                    padding: "7px 14px",
                    borderRadius: 0,
                  }}
                >
                  ATT&CK Flow Builder (.afb)
                </button>
                <button
                  onClick={() => {
                    exportStix(flatSteps, sessionId);
                    setExportOpen(false);
                  }}
                  style={{
                    ...btnStyle,
                    display: "block",
                    width: "100%",
                    textAlign: "left",
                    border: "none",
                    padding: "7px 14px",
                    borderRadius: 0,
                  }}
                >
                  STIX 2.1 Bundle (.json)
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      <div style={{ overflow: "auto" }}>
        <svg
          width={totalW * zoom}
          height={totalH * zoom}
          viewBox={`0 0 ${totalW} ${totalH}`}
          style={{ display: "block" }}
        >
          <defs>
            <filter id={SHADOW_ID} x="-5%" y="-5%" width="115%" height="115%">
              <feDropShadow dx="2" dy="2" stdDeviation="2" floodColor="rgba(0,0,0,0.2)" />
            </filter>
          </defs>

          {lines.map((l, i) => {
            if (l.type === "connector") {
              return <ConnectorLine key={"l" + i} x1={l.x1} y1={l.y1} x2={l.x2} y2={l.y2} />;
            }
            if (l.type === "connector-h") {
              return (
                <ConnectorLine key={"l" + i} x1={l.x1} y1={l.y1} x2={l.x2} y2={l.y2} horizontal />
              );
            }
            if (l.type === "fan") {
              return <FanLine key={"l" + i} x1={l.x1} y1={l.y1} x2={l.x2} y2={l.y2} />;
            }
            if (l.type === "fan-h") {
              return <FanLineH key={"l" + i} x1={l.x1} y1={l.y1} x2={l.x2} y2={l.y2} />;
            }
            if (l.type === "trunk" || l.type === "trunk-h") {
              return (
                <line
                  key={"l" + i}
                  x1={l.x1}
                  y1={l.y1}
                  x2={l.x2}
                  y2={l.y2}
                  stroke={LINE_COLOR}
                  strokeWidth={LINE_W}
                />
              );
            }
            if (l.type === "arrow-down") {
              return <ArrowDown key={"l" + i} x={l.x} y={l.y} />;
            }
            if (l.type === "arrow-right") {
              return <ArrowRight key={"l" + i} x={l.x} y={l.y} />;
            }
            return null;
          })}

          {allNodes.map((n, i) => (
            <ActionNode key={i} step={n.step} x={n.x} y={n.y} w={NODE_W} compact={compact} />
          ))}
        </svg>
      </div>
    </div>
  );
}

export {
  normalize as _normalizeForTest,
  exportAfb as _exportAfbForTest,
  exportStix as _exportStixForTest,
};
