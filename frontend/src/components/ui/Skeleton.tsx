// Skeleton: placeholder bars, hidden from assistive tech; the loading region carries aria-busy.
export function Skeleton({ lines = 1, width = '100%' }: { lines?: number; width?: string }) {
  return (
    <span className="skeleton-lines" aria-hidden="true">
      {Array.from({ length: Math.max(1, lines) }, (_, i) => (
        <span key={i} className="skeleton" style={{ width }} />
      ))}
    </span>
  )
}
