// Sparkline: inline SVG, decorative; the current value is shown next to it as text.
export function Sparkline({ data, height = 32 }: { data: number[]; height?: number }) {
  if (data.length < 2) return null
  const max = Math.max(...data)
  const min = Math.min(...data)
  const span = max - min || 1
  const points = data
    .map((v, i) => `${((i / (data.length - 1)) * 100).toFixed(1)},${(28 - ((v - min) / span) * 24).toFixed(1)}`)
    .join(' ')
  return (
    <svg className="spark" viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true"
      focusable="false" style={{ height }}>
      <polygon className="area" points={`0,32 ${points} 100,32`} />
      <polyline className="line" points={points} />
    </svg>
  )
}
