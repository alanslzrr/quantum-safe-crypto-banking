"use client";

import { isValidElement, useEffect, useLayoutEffect, useRef } from "react";
import type { HTMLAttributes, ReactNode } from "react";
import {
  AnimatePresence,
  animate,
  motion,
  useIsPresent,
  useMotionValue,
  type AnimationPlaybackControls,
  type HTMLMotionProps,
  type TargetAndTransition,
  type Transition,
} from "motion/react";
import { motionTokens } from "@/lib/motion-tokens";
import { useLiveReducedMotion } from "@/lib/use-live-reduced-motion";
import styles from "./badge.module.css";

export type BadgeTone = "neutral" | "success" | "info" | "warning" | "danger";
export type BadgeSize = "sm" | "md" | "lg";
export type BadgeColor = "teal" | "sky" | "orchid" | "violet" | "rose" | "amber";

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
  size?: BadgeSize;
  icon?: ReactNode;
  dot?: boolean;
  color?: BadgeColor;
  outline?: boolean;
  pill?: boolean;
}

const exitFast: Transition = {
  duration: motionTokens.duration.fast,
  ease: [...motionTokens.ease.standard],
};
const textIn: TargetAndTransition = {
  opacity: 0,
  y: "0.3em",
  filter: `blur(${motionTokens.blur.soft}px)`,
};
const textOut: TargetAndTransition = {
  opacity: 0,
  y: "-0.3em",
  filter: `blur(${motionTokens.blur.subtle}px)`,
  transition: exitFast,
};
const iconIn: TargetAndTransition = {
  opacity: 0,
  scale: 0.6,
  filter: `blur(${motionTokens.blur.subtle}px)`,
};
const shown: TargetAndTransition = {
  opacity: 1,
  y: "0em",
  scale: 1,
  filter: "blur(0px)",
};
const fadeOnly: TargetAndTransition = {
  opacity: 0,
  transition: { duration: motionTokens.duration.instant },
};

/** Outgoing copies are hidden from assistive tech while they fade, so only the current text is read. */
function Swap(props: HTMLMotionProps<"span">) {
  const present = useIsPresent();
  return (
    <motion.span
      {...props}
      aria-hidden={present ? props["aria-hidden"] : true}
    />
  );
}

const iconTypes = new WeakMap<object, number>();
let nextIconType = 0;
/** A new icon component crossfades in; re-rendering the same icon stays still. */
function iconKey(icon: ReactNode) {
  if (!isValidElement(icon)) return "icon";
  const type: unknown = icon.type;
  if (typeof type === "string") return `tag:${type}`;
  if ((typeof type === "object" && type !== null) || typeof type === "function") {
    let id = iconTypes.get(type);
    if (id === undefined) { id = ++nextIconType; iconTypes.set(type, id); }
    return `component:${id}`;
  }
  return `other:${String(type)}`;
}

export function Badge({
  tone = "neutral",
  size = "md",
  icon,
  dot = false,
  color,
  outline = false,
  pill = false,
  className,
  children,
  ...props
}: BadgeProps) {
  const reduce = useLiveReducedMotion();
  const text =
    typeof children === "string" || typeof children === "number"
      ? String(children)
      : null;
  const glyphKey = icon ? iconKey(icon) : dot ? "dot" : "";
  const body = useRef<HTMLSpanElement>(null);
  const content = useRef<HTMLSpanElement>(null);
  // Width stays auto at rest. Only a new label or icon springs it from the old size to the new one; passive reflows (a font swap, a hidden parent) follow instantly.
  const width = useMotionValue<number | "auto">("auto");
  useLayoutEffect(() => {
    if (!reduce) return;
    width.jump("auto");
    if (body.current) body.current.style.width = "auto";
  }, [reduce, width]);
  const changePending = useRef(false);
  useLayoutEffect(() => {
    changePending.current = true;
    let second = 0;
    const first = requestAnimationFrame(() => {
      second = requestAnimationFrame(() => { changePending.current = false; });
    });
    return () => { cancelAnimationFrame(first); cancelAnimationFrame(second); };
  }, [text, glyphKey]);
  useEffect(() => {
    const node = content.current;
    if (!node || typeof ResizeObserver === "undefined") return;
    let last: number | undefined;
    let controls: AnimationPlaybackControls | undefined;
    const settle = () => {
      width.jump("auto");
      if (body.current) body.current.style.width = "auto";
    };
    const observer = new ResizeObserver(([entry]) => {
      if (!entry) return;
      const next = entry.borderBoxSize?.[0]?.inlineSize ?? node.offsetWidth;
      const current = width.get();
      const from = typeof current === "number" ? current : last;
      last = next;
      controls?.stop();
      const changed = changePending.current;
      changePending.current = false;
      if (
        reduce ||
        from === undefined ||
        from === next ||
        !changed
      )
        return settle();
      // Pin the old width before this frame paints, then spring to the new one.
      if (body.current) body.current.style.width = `${from}px`;
      controls = animate(width, [from, next], {
        ...motionTokens.spring.morph,
        onComplete: settle,
      });
    });
    observer.observe(node);
    return () => {
      observer.disconnect();
      controls?.stop();
    };
  }, [width, reduce]);
  const enter: Transition = reduce
    ? { duration: motionTokens.duration.instant }
    : {
        duration: motionTokens.duration.standard,
        ease: [...motionTokens.ease.enter],
      };
  const classes = [styles.badge, styles[tone], color && styles[color], styles[size], icon && styles.withIcon, !icon && dot && styles.withDot, outline && styles.outline, pill && styles.pill, className]
    .filter(Boolean)
    .join(" ");
  // The pill follows its content: text and icon swap in place while the width springs to the new size.
  return (
    <span {...props} className={classes}>
      <motion.span ref={body} className={styles.body} style={{ width }}>
        <span ref={content} className={styles.content}>
          {icon ? (
            <span className={styles.icon} aria-hidden="true">
              <AnimatePresence key={reduce ? "reduced" : "normal"} mode="popLayout" initial={false}>
                <Swap
                  key={glyphKey}
                  className={styles.glyph}
                  initial={reduce ? { opacity: 0 } : iconIn}
                  animate={shown}
                  exit={reduce ? fadeOnly : { ...iconIn, transition: exitFast }}
                  transition={reduce ? enter : motionTokens.spring.snappy}
                >
                  {icon}
                </Swap>
              </AnimatePresence>
            </span>
          ) : dot ? <span className={styles.dot} aria-hidden="true" /> : null}
          {text === null ? (
            children
          ) : (
            <span className={styles.label}>
              <AnimatePresence key={reduce ? "reduced" : "normal"} mode="popLayout" initial={false}>
                <Swap
                  key={text}
                  className={styles.text}
                  initial={reduce ? { opacity: 0 } : textIn}
                  animate={shown}
                  exit={reduce ? fadeOnly : textOut}
                  transition={enter}
                >
                  {text}
                </Swap>
              </AnimatePresence>
            </span>
          )}
        </span>
      </motion.span>
    </span>
  );
}

export default Badge;
