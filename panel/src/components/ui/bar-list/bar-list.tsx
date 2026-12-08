"use client";

import type { CSSProperties, ReactNode } from "react";
import styles from "./bar-list.module.css";

export interface BarListItem {
  id: string;
  label: string;
  value: number;
  displayValue: string;
  meta?: string;
  icon?: ReactNode;
}

export interface BarListProps {
  items: readonly BarListItem[];
  label: string;
  maxValue?: number;
  separators?: boolean;
}

export function BarList({ items, label, maxValue, separators = false }: BarListProps) {
  const max = maxValue ?? Math.max(1, ...items.map((item) => item.value));
  return (
    <ul
      className={[styles.list, separators ? styles.separators : ""].filter(Boolean).join(" ")}
      aria-label={label}
    >
      {items.map((item) => (
        <li key={item.id} className={styles.row}>
          <div className={styles.label}>
            <span
              className={styles.fill}
              style={{ "--share": Math.max(0.03, Math.min(1, item.value / max)) } as CSSProperties}
              aria-hidden="true"
            />
            {item.icon}
            <span style={{ position: "relative" }}>{item.label}</span>
          </div>
          <span className={styles.value}>
            {item.displayValue}
            {item.meta ? (
              <span style={{ color: "var(--text-muted)", fontWeight: 400, marginLeft: 8 }}>
                {item.meta}
              </span>
            ) : null}
          </span>
        </li>
      ))}
    </ul>
  );
}
