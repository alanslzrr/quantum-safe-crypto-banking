import { forwardRef, type CSSProperties, type HTMLAttributes } from "react";
import styles from "./surface.module.css";

export interface SurfaceProps extends HTMLAttributes<HTMLElement> {
  /** Optional composition width. All chart examples preserve their individual observed maximum. */
  maxWidth?: CSSProperties["maxWidth"];
  /** Source spacing tokens make different chart arrangements possible without changing the shared surface. */
  gap?: CSSProperties["gap"];
}
/** Flat, source-grounded card composition: semantic surface, 34px radius, one-pixel edge and responsive padding. */
export const Surface = forwardRef<HTMLElement, SurfaceProps>(function Surface(
  { children, maxWidth, gap, className = "", style, ...props },
  ref,
) {
  return (
    <section
      ref={ref}
      {...props}
      className={`${styles.surface} ${className}`}
      style={{ maxWidth, gap, ...style }}
    >
      {children}
    </section>
  );
});
