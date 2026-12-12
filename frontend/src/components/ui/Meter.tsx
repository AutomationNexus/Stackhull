// Meter: a labelled role="meter" bar; the figure itself belongs beside it as text (StatTile).
export function Meter({ value, min = 0, max = 100, label, tone, text }: {
  value: number
  min?: number
  max?: number
  label: string
  tone?: 'ok' | 'warn' | 'fail' | 'info'
  text?: string
}) {
  const pct = max > min ? Math.min(100, Math.max(0, ((value - min) / (max - min)) * 100)) : 0
  return (
    <span className="meter" data-tone={tone} role="meter" aria-label={label} aria-valuenow={value}
      aria-valuemin={min} aria-valuemax={max} aria-valuetext={text}>
      <i style={{ width: `${pct}%` }} />
    </span>
  )
}
