const TIERS = {
  1: { label: "BEACON", color: "#636366" },
  2: { label: "SCRIPTED", color: "var(--blue)" },
  "2+": { label: "ENHANCED", color: "var(--cyan, #06b6d4)" },
  3: { label: "DECEPTION ENV", color: "var(--purple)" },
};

export default function TierBadge({ tier }) {
  const t = TIERS[tier] || TIERS[1];
  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 4,
        fontSize: 9,
        fontWeight: 700,
        letterSpacing: "0.08em",
        padding: "2px 8px",
        borderRadius: 4,
        backgroundColor: `color-mix(in srgb, ${t.color} 12%, transparent)`,
        color: t.color,
        border: `1px solid color-mix(in srgb, ${t.color} 25%, transparent)`,
        fontFamily: "var(--mono)",
      }}
    >
      T{tier} {t.label}
    </span>
  );
}
