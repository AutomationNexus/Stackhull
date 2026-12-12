// StatTile: a counter tile whose figure is always text; a Meter or Sparkline may sit under it.
import type { ReactNode } from 'react'

export function StatTile({ label, value, meta, as: Tag = 'div', children }: {
  label: ReactNode
  value: ReactNode
  meta?: ReactNode
  as?: 'div' | 'li' | 'article'
  children?: ReactNode
}) {
  return (
    <Tag className="panel stat">
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {meta != null && <span className="stat-meta">{meta}</span>}
      {children}
    </Tag>
  )
}
