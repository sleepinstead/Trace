import type { Verdict } from "../lib/api";
import { VERDICT_TONE } from "../lib/format";
import { useCountUp } from "../lib/useCountUp";

const TICKS = 60;

/** Risk as a ruler of ticks, filled in step with the counting number, with the verdict thresholds marked. */
export default function Gauge({ score, verdict, thresholds, delay = 0 }: { score: number; verdict: Verdict; thresholds: { suspicious: number; malicious: number }; delay?: number }) {
  const shown = useCountUp(score, { duration: delay ? 0.9 : 0.6, delay });
  return (
    <div className="gauge" data-tone={VERDICT_TONE[verdict]} role="img" aria-label={`Risk score ${score} out of 100`}>
      <div className="gauge-num">
        {Math.round(shown)}
        <span>/100</span>
      </div>
      <div className="gauge-ticks" aria-hidden="true">
        {Array.from({ length: TICKS }, (_, i) => {
          return <i key={i} data-on={((i + 0.5) / TICKS) * 100 <= shown} />;
        })}
      </div>
      <div className="gauge-labels" aria-hidden="true">
        <span style={{ left: `${thresholds.suspicious}%` }}>Suspicious</span>
        <span style={{ left: `${thresholds.malicious}%` }}>Phishing</span>
      </div>
    </div>
  );
}
