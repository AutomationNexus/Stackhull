// PageHeader: the one h1 of a route, a muted summary and the page actions on the right.
import type { ReactNode } from 'react'

export function PageHeader({ title, summary, actions }: { title: ReactNode; summary?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-header">
      <div><h1>{title}</h1>{summary != null && <p>{summary}</p>}</div>
      {actions != null && <div className="actions">{actions}</div>}
    </header>
  )
}
