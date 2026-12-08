export const accents = [
  "neutral",
  "violet",
  "blue",
  "green",
  "amber",
  "orange",
  "coral",
  "rose",
] as const;
export type Accent = (typeof accents)[number];
export type Theme = "light" | "dark";
export const accentColors: Record<Accent, string> = {
  neutral: "oklch(33% 0 0)",
  violet: "#7747ff",
  blue: "#0562ef",
  green: "#0db879",
  amber: "#f3ad20",
  orange: "#f48120",
  coral: "#f15f55",
  rose: "#ed4e9d",
};
/** Applies the foundation theme to the document root. */
export function applyTheme(
  theme: Theme,
  accent: Accent = "neutral",
  element: HTMLElement = document.documentElement,
) {
  element.dataset.theme = theme;
  element.dataset.accent = accent;
}
