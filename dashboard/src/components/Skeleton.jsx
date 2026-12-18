/**
 * Skeleton loading placeholders.
 *
 * Variants:
 *   Skeleton      — base rectangle with pulse animation
 *   SkeletonText  — single line placeholder (60% width)
 *   SkeletonCard  — stat card placeholder
 *   SkeletonTable — 5 rows of placeholder lines
 */

const pulseCSS = `
@keyframes skeletonPulse {
  0%, 100% { opacity: 1; }
  50%      { opacity: 0.4; }
}
`;

const baseStyle = (width, height, borderRadius) => ({
  width,
  height,
  borderRadius,
  background: "var(--bg-row)",
  animation: "skeletonPulse 1.5s ease-in-out infinite",
});

export default function Skeleton({ width = "100%", height = 16, borderRadius = 4, style }) {
  return (
    <>
      <style>{pulseCSS}</style>
      <div style={{ ...baseStyle(width, height, borderRadius), ...style }} aria-hidden="true" />
    </>
  );
}

export function SkeletonText({ width = "60%", height = 12, style }) {
  return <Skeleton width={width} height={height} borderRadius={4} style={style} />;
}

export function SkeletonCard({ style }) {
  return (
    <div
      style={{
        background: "var(--bg-panel)",
        border: "1px solid var(--border)",
        borderRadius: 6,
        padding: 16,
        display: "flex",
        flexDirection: "column",
        gap: 10,
        ...style,
      }}
      aria-hidden="true"
    >
      <style>{pulseCSS}</style>
      <div style={baseStyle("40%", 10, 4)} />
      <div style={baseStyle("60%", 22, 4)} />
    </div>
  );
}

export function SkeletonTable({ rows = 5, style }) {
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: 10,
        padding: "16px",
        ...style,
      }}
      aria-hidden="true"
    >
      <style>{pulseCSS}</style>
      {/* Header row */}
      <div style={{ display: "flex", gap: 12, marginBottom: 4 }}>
        <div style={baseStyle("15%", 10, 4)} />
        <div style={baseStyle("20%", 10, 4)} />
        <div style={baseStyle("30%", 10, 4)} />
        <div style={baseStyle("15%", 10, 4)} />
      </div>
      {/* Data rows */}
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} style={{ display: "flex", gap: 12, alignItems: "center" }}>
          <div style={baseStyle("15%", 14, 4)} />
          <div style={baseStyle("20%", 14, 4)} />
          <div style={baseStyle("35%", 14, 4)} />
          <div style={baseStyle("12%", 14, 4)} />
        </div>
      ))}
    </div>
  );
}
