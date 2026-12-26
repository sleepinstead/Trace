import { useEffect, useRef, useState, type CSSProperties, type ReactNode, type RefObject } from "react";
import { inView, motion } from "motion/react";
import { spring } from "../lib/motion";

/** True once the element's parent has scrolled into view. A bar scaled to nothing has no area of its own to observe. */
export function useTrackSeen(ref: RefObject<Element | null>) {
  const [seen, setSeen] = useState(false);
  useEffect(() => inView(ref.current!.parentElement!, () => setSeen(true)), [ref]);
  return seen;
}

/** A data bar that grows from its origin the first time it scrolls into view. Scales rather than resizes, so it stays on the compositor. */
export function Grow({ width, from = "left", delay = 0, className, tone, style }: { width: string; from?: "left" | "right"; delay?: number; className?: string; tone?: string; style?: CSSProperties }) {
  const ref = useRef<HTMLSpanElement>(null);
  const seen = useTrackSeen(ref);
  return (
    <motion.span
      ref={ref}
      className={className}
      data-tone={tone}
      style={{ ...style, width, originX: from === "left" ? 0 : 1 }}
      initial={{ scaleX: 0 }}
      animate={{ scaleX: seen ? 1 : 0 }}
      transition={{ ...spring.data, delay }}
    />
  );
}

/** Content that rises into place the first time it scrolls into view. */
export function Reveal({ children, delay = 0, className }: { children: ReactNode; delay?: number; className?: string }) {
  return (
    <motion.div className={className} initial={{ opacity: 0, y: 28 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true, amount: 0.25 }} transition={{ ...spring.move, visualDuration: 0.5, delay }}>
      {children}
    </motion.div>
  );
}

/** Pops new content in when `id` changes, for icons that swap in place. */
export function Swap({ id, children, spin = 0 }: { id: string; children: ReactNode; spin?: number }) {
  return (
    <motion.span key={id} className="swap" initial={{ scale: 0.4, opacity: 0, rotate: spin }} animate={{ scale: 1, opacity: 1, rotate: 0 }} transition={spring.pop}>
      {children}
    </motion.span>
  );
}

/** Position in a staggered `.rise` sequence, read by CSS. */
export const order = (i: number) => ({ "--i": i }) as CSSProperties;
