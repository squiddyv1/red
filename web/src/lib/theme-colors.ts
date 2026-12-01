"use client";

import * as React from "react";

// Canvas libraries (G6) need concrete colour strings at runtime, so the palette is
// read back from the CSS tokens instead of being copied as hex values. Reads are
// refreshed whenever the `dark` class flips on <html>, so light and dark both work.

export type ThemeColors = {
  background: string;
  card: string;
  foreground: string;
  muted: string;
  mutedForeground: string;
  border: string;
  primary: string;
  primaryForeground: string;
  accent: string;
  accentForeground: string;
  sage: string;
  sageStrong: string;
  ochre: string;
  ochreStrong: string;
  steel: string;
  steelStrong: string;
  sand: string;
  sevHigh: string;
  sevHighStrong: string;
  chart1: string;
  chart2: string;
  chart3: string;
  chart4: string;
  chart5: string;
};

const TOKENS: Record<keyof ThemeColors, string> = {
  background: "--background",
  card: "--card",
  foreground: "--foreground",
  muted: "--muted",
  mutedForeground: "--muted-foreground",
  border: "--border",
  primary: "--primary",
  primaryForeground: "--primary-foreground",
  accent: "--accent",
  accentForeground: "--accent-foreground",
  sage: "--sage",
  sageStrong: "--sage-strong",
  ochre: "--ochre",
  ochreStrong: "--ochre-strong",
  steel: "--steel",
  steelStrong: "--steel-strong",
  sand: "--sand",
  sevHigh: "--sev-high",
  sevHighStrong: "--sev-high-strong",
  chart1: "--chart-1",
  chart2: "--chart-2",
  chart3: "--chart-3",
  chart4: "--chart-4",
  chart5: "--chart-5",
};

// Server render / first paint: canvas colours are meaningless before the DOM is
// available, but they must be valid colour keywords rather than empty strings.
const FALLBACK = Object.fromEntries(Object.entries(TOKENS).map(([key]) => [key, "currentColor"])) as ThemeColors;

export function readThemeColors(): ThemeColors {
  const styles = getComputedStyle(document.documentElement);
  const colors = {} as ThemeColors;
  for (const [key, token] of Object.entries(TOKENS) as Array<[keyof ThemeColors, string]>) {
    colors[key] = styles.getPropertyValue(token).trim() || FALLBACK[key];
  }
  return colors;
}

export function useThemeColors(): ThemeColors {
  const [colors, setColors] = React.useState<ThemeColors>(FALLBACK);

  React.useEffect(() => {
    const root = document.documentElement;
    const sync = () => setColors(readThemeColors());
    sync();
    // The theme boot script and the switcher toggle `dark` on <html>; no attribute
    // observer is enough to catch a system-preference flip too.
    const observer = new MutationObserver(sync);
    observer.observe(root, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, []);

  return colors;
}

// Canvas masks and label halos need transparency, which CSS tokens don't carry.
export function withAlpha(color: string, alpha: number): string {
  const clamped = Math.min(1, Math.max(0, alpha));
  const hex = color.trim();
  const short = /^#([0-9a-f]{3})$/i.exec(hex);
  if (short) {
    const [r, g, b] = short[1].split("").map((c) => Number.parseInt(c + c, 16));
    return `rgba(${r}, ${g}, ${b}, ${clamped})`;
  }
  const long = /^#([0-9a-f]{6})$/i.exec(hex);
  if (long) {
    const value = Number.parseInt(long[1], 16);
    return `rgba(${(value >> 16) & 255}, ${(value >> 8) & 255}, ${value & 255}, ${clamped})`;
  }
  const rgb = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i.exec(hex);
  if (rgb) return `rgba(${rgb[1]}, ${rgb[2]}, ${rgb[3]}, ${clamped})`;
  return color;
}
