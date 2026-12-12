// RangeChart: one series over time as an inline SVG line, filled with the accent tint
// (accent on the data figure only). The line breaks where nothing was sampled. The chart
// is the picture; every figure is repeated in the page's own data table, so the SVG carries only a
// one-sentence aria-label and the time axis is aria-hidden decoration.
export interface ChartPoint {
  at: number
  /** Epoch seconds and the bucket's figure; null is a bucket with no reading. */
  value: number | null
}

const W = 600
const H = 140
const PAD = 8
const BASE = H - PAD

/** Split the series on nulls; a run of one point is drawn as a dot, longer runs as a line. */
function runs(points: ChartPoint[]): ChartPoint[][] {
  const out: ChartPoint[][] = []
  let cur: ChartPoint[] = []
  for (const p of points) {
    if (p.value == null) {
      if (cur.length) out.push(cur)
      cur = []
    } else {
      cur.push(p)
    }
  }
  if (cur.length) out.push(cur)
  return out
}

export function RangeChart({ points, label, format, max = 100, timeLabel }: {
  /** The series, oldest first. */
  points: ChartPoint[]
  /** What is plotted, used in the accessible summary ("CPU use"). */
  label: string
  /** A value as the operator reads it ("42.0%"); also used in the summary. */
  format: (value: number) => string
  /** The top of the vertical scale (100 for a percentage). */
  max?: number
  /** A bucket's epoch seconds as an axis label. */
  timeLabel: (at: number) => string
}) {
  const values = points.map((p) => p.value).filter((v): v is number => v != null)
  if (values.length === 0) return <p className="muted chart-empty">No samples in this range.</p>
  const t0 = points[0]?.at ?? 0
  const t1 = points[points.length - 1]?.at ?? t0
  const span = t1 - t0 || 1
  const x = (at: number) => (t1 === t0 ? W / 2 : ((at - t0) / span) * W)
  const y = (v: number) => BASE - (Math.min(Math.max(v, 0), max) / max) * (BASE - PAD)

  const last = values[values.length - 1]
  const summary = `${label}: ${values.length} sample${values.length === 1 ? '' : 's'} from ` +
    `${format(Math.min(...values))} to ${format(Math.max(...values))}, latest ${format(last)}.`

  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={summary} focusable="false">
        {[0, 0.5, 1].map((f) => (
          <line key={f} className="chart-grid" x1="0" x2={W} y1={y(max * f)} y2={y(max * f)} />
        ))}
        {runs(points).map((run) => {
          const d = run.map((p) => `${x(p.at).toFixed(1)},${y(p.value as number).toFixed(1)}`).join(' ')
          if (run.length === 1) {
            const [px, py] = d.split(',')
            return <circle key={run[0].at} className="chart-dot" cx={px} cy={py} r="2.5" />
          }
          return (
            <g key={run[0].at}>
              <polygon className="chart-area" points={`${x(run[0].at).toFixed(1)},${BASE} ${d} ${x(run[run.length - 1].at).toFixed(1)},${BASE}`} />
              <polyline className="chart-line" points={d} vectorEffect="non-scaling-stroke" />
            </g>
          )
        })}
      </svg>
      <figcaption className="chart-axis" aria-hidden="true">
        <span>{timeLabel(t0)}</span>
        <span>{timeLabel(t1)}</span>
      </figcaption>
    </figure>
  )
}
