import { useState, useEffect } from "react";

/**
 * Read a set of CSS custom properties as resolved color strings.
 * Re-reads when the color-scheme / theme changes via MutationObserver on <html>.
 *
 * Usage:
 *   const colors = useCSSVars(["--accent", "--border", "--text-dim"]);
 *   // colors["--accent"] => "#2563eb"
 */
export default function useCSSVars(varNames) {
  const read = () => {
    const style = getComputedStyle(document.documentElement);
    const out = {};
    for (const v of varNames) {
      out[v] = style.getPropertyValue(v).trim() || "#888";
    }
    return out;
  };

  const [colors, setColors] = useState(read);

  useEffect(() => {
    // Re-read when <html> attributes change (theme toggle typically sets data-theme or class)
    const observer = new MutationObserver(() => setColors(read()));
    observer.observe(document.documentElement, { attributes: true });
    return () => observer.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return colors;
}
