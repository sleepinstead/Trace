import { useEffect, useRef, useState } from "react";
import { animate, useReducedMotion } from "motion/react";
import { spring } from "./motion";

/** Spring a number to `target`, always from the value on screen. Jumps straight there when reduced motion is on. */
export function useCountUp(target: number, { duration = 0.6, delay = 0 } = {}) {
  const reduce = useReducedMotion();
  const [value, setValue] = useState(reduce ? target : 0);
  const live = useRef(value);

  useEffect(() => {
    const set = (v: number) => {
      live.current = v;
      setValue(v);
    };
    if (reduce) {
      set(target);
      return;
    }
    const controls = animate(live.current, target, { ...spring.data, visualDuration: duration, delay, onUpdate: set });
    return () => controls.stop();
  }, [target, duration, delay, reduce]);

  return value;
}
