import { useLayoutEffect, useRef, type RefObject } from "react";
import { animate, useReducedMotion, type Transition } from "motion/react";

/** The app's whole motion vocabulary. `visualDuration` is Apple's "response"; bounce is 1 minus the damping ratio. */
export const spring = {
  /** Selection moving between options: pills, tabs, switches. */
  select: { type: "spring", visualDuration: 0.26, bounce: 0.24 },
  /** Small things arriving: menus, toasts, checks. */
  pop: { type: "spring", visualDuration: 0.3, bounce: 0.3 },
  /** Larger surfaces and layout shifts. */
  move: { type: "spring", visualDuration: 0.36, bounce: 0.14 },
  /** Data. Never overshoots, because a bar past its value is a wrong value. */
  data: { type: "spring", visualDuration: 0.6, bounce: 0 },
} satisfies Record<string, Transition>;

/** Leaving is quicker than arriving, and never bounces. */
export const leave: Transition = { duration: 0.14, ease: [0.4, 0, 1, 1] };

/** Springs a container to its new natural height whenever `dep` changes, from wherever it is on screen right now. */
export function useSpringHeight(ref: RefObject<HTMLElement | null>, dep: unknown) {
  const reduce = useReducedMotion();
  const painted = useRef(0);
  const running = useRef<{ stop: () => void } | null>(null);

  useLayoutEffect(() => {
    const el = ref.current!;
    const observer = new ResizeObserver(() => {
      painted.current = el.offsetHeight;
    });
    observer.observe(el);
    return () => {
      observer.disconnect();
      running.current?.stop();
      release(el);
    };
  }, [ref]);

  useLayoutEffect(() => {
    const el = ref.current!;
    const from = painted.current;
    running.current?.stop();
    release(el);
    const to = el.offsetHeight;
    if (reduce || !from || Math.abs(from - to) < 2) return;
    el.style.height = `${from}px`;
    el.style.overflow = "hidden";
    running.current = animate(from, to, {
      ...spring.move,
      onUpdate: (v) => {
        el.style.height = `${v}px`;
      },
      onComplete: () => release(el),
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dep]);
}

function release(el: HTMLElement) {
  el.style.height = "";
  el.style.overflow = "";
}
