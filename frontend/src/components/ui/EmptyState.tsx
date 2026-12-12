// EmptyState: a heading, one explanation line and an optional action.
import type { ReactNode } from 'react'

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children != null && <p>{children}</p>}
      {action}
    </div>
  )
}
