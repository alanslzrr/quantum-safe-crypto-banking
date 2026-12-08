"use client";

import { forwardRef, useEffect, useLayoutEffect, useRef, useState } from "react";
import { AnimatePresence, animate, motion, useMotionValue, useIsPresent, type AnimationPlaybackControls, type HTMLMotionProps, type Variants } from "motion/react";
import { motionTokens } from "@/lib/motion-tokens";
import { useLiveReducedMotion } from "@/lib/use-live-reduced-motion";
import { AnimatedCounter } from "@/components/ui/animated-counter/animated-counter";
import styles from "./metric-card.module.css";
export interface MetricCardProps { label: string; value: number; suffix?: string; context: string; change?: string }

/** Copy that holds a number enters from the side it moved toward: a larger value rises from below, a smaller one drops from above. */
const rise: Variants = { hidden: (direction: number) => ({ opacity: 0, y: `${.3 * direction}em`, filter: `blur(${motionTokens.blur.soft}px)` }), shown: { opacity: 1, y: 0, filter: "blur(0px)", transition: { duration: motionTokens.duration.standard, ease: [...motionTokens.ease.enter] } }, gone: (direction: number) => ({ opacity: 0, y: `${-.3 * direction}em`, filter: `blur(${motionTokens.blur.subtle}px)`, transition: { duration: motionTokens.duration.fast, ease: [...motionTokens.ease.standard] } }) };
const fade: Variants = { hidden: { opacity: 0, y: 0, filter: "blur(0px)" }, shown: { opacity: 1, y: 0, filter: "blur(0px)", transition: { duration: motionTokens.duration.instant } }, gone: { opacity: 0, y: 0, filter: "blur(0px)", transition: { duration: motionTokens.duration.instant } } };

// Retained exit frames must not duplicate the current accessible copy.
const OutgoingText = forwardRef<HTMLSpanElement, HTMLMotionProps<"span">>(function OutgoingText(props, ref) {
  const present = useIsPresent();
  return <motion.span {...props} ref={ref} aria-hidden={!present || undefined} />;
});
const ChangeChip = forwardRef<HTMLElement, HTMLMotionProps<"small">>(function ChangeChip(props, ref) {
  const present = useIsPresent();
  return <motion.small {...props} ref={ref} aria-hidden={!present || undefined} />;
});

/** New copy rises in while the old copy leaves; `morph` springs the wrapper to the new text's width instead of letting it snap. */
function Swap({ text, direction, reduceMotion, morph = false, block = false }: { text: string; direction: number; reduceMotion: boolean; morph?: boolean; block?: boolean }) {
  const sizer = useRef<HTMLSpanElement>(null);
  const width = useMotionValue<number | "auto">("auto");
  useLayoutEffect(() => { if (reduceMotion) width.jump("auto"); }, [reduceMotion, width]);
  useEffect(() => {
    const node = sizer.current;
    if (!node || typeof ResizeObserver === "undefined") return;
    let measured: string | null = null;
    let controls: AnimationPlaybackControls | undefined;
    // Layout size, not the transformed rect, so a scaling parent never leaves the text clipped. Only a new text springs; font loads jump.
    const observer = new ResizeObserver(([entry]) => {
      if (!entry) return;
      const next = entry.borderBoxSize?.[0]?.inlineSize ?? node.offsetWidth;
      controls?.stop();
      if (next && measured !== null && measured !== node.textContent && !reduceMotion) controls = animate(width, next, motionTokens.spring.morph);
      else width.jump(next || "auto");
      measured = next ? node.textContent : null;
    });
    observer.observe(node);
    return () => { observer.disconnect(); controls?.stop(); };
  }, [morph, reduceMotion, width]);
  return <motion.span className={block ? styles.swapBlock : styles.swap} style={morph ? { width } : undefined}>
    {morph && <span ref={sizer} className={styles.sizer} aria-hidden="true">{text}</span>}
    <AnimatePresence key={reduceMotion ? "reduced" : "normal"} mode="popLayout" initial={false} custom={direction}><OutgoingText key={text} className={styles.text} custom={direction} variants={reduceMotion ? fade : rise} initial="hidden" animate="shown" exit="gone">{text}</OutgoingText></AnimatePresence>
  </motion.span>;
}

/** Preserve the fractional digits encoded by a finite number, including exponent notation. */
function fractionDigits(value: number) {
  if (!Number.isFinite(value)) return 0;
  const [mantissa, exponent = "0"] = Math.abs(value).toString().toLowerCase().split("e");
  const fraction = mantissa?.split(".")[1]?.length ?? 0;
  return Math.min(100, Math.max(0, fraction - Number(exponent)));
}

export function MetricCard({ label, value, suffix, context, change }: MetricCardProps) {
  const reduceMotion = useLiveReducedMotion();
  const [trend, setTrend] = useState({ value, direction: 1 });
  if (!Object.is(value, trend.value)) setTrend({ value, direction: value < trend.value ? -1 : value > trend.value ? 1 : trend.direction });
  return <article data-ui="" className={styles.card}>
    <div className={styles.top}><span><Swap text={label} direction={trend.direction} reduceMotion={reduceMotion} block /></span><AnimatePresence key={reduceMotion ? "reduced" : "normal"} initial={false}>{change && <ChangeChip key="change" data-trend={/^[+]/.test(change) ? "up" : /^[-−]/.test(change) ? "down" : undefined} initial={{ opacity: 0, scale: reduceMotion ? 1 : .96 }} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0, scale: reduceMotion ? 1 : .96, transition: { duration: motionTokens.duration.fast, ease: [...motionTokens.ease.standard] } }} transition={reduceMotion ? { duration: 0 } : motionTokens.spring.snappy}><Swap text={change} direction={trend.direction} reduceMotion={reduceMotion} morph /></ChangeChip>}</AnimatePresence></div>
    <AnimatedCounter value={value} suffix={suffix} decimals={fractionDigits(value)} animateOnView />
    <p><Swap text={context} direction={trend.direction} reduceMotion={reduceMotion} block /></p>
  </article>;
}
