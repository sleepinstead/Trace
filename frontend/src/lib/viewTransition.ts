import { flushSync } from "react-dom";

/** What kind of change is happening. CSS in shell.css picks the choreography from `html[data-nav]`. */
export type NavKind = "forward" | "back" | "verdict" | "theme";

let latest: ViewTransition | null = null;

/** Apply a state change through a browser view transition, or directly where that isn't supported. */
export function viewTransition(kind: NavKind, update: () => void) {
  if (!document.startViewTransition) {
    update();
    return;
  }
  const root = document.documentElement;
  root.dataset.nav = kind;
  const transition = document.startViewTransition(() => flushSync(update));
  latest = transition;
  transition.ready.catch(() => {}); // rejects when a newer change skips this one
  void transition.finished.finally(() => {
    if (latest === transition) delete root.dataset.nav;
  });
}
