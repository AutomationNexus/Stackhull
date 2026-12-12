// Panel: a glass block with a heading; a region named by that heading, busy while loading.
import { useId, type ReactNode } from 'react'
import { Skeleton } from './Skeleton'

export function Panel({ title, actions, loading = false, children }: {
  title: ReactNode
  actions?: ReactNode
  loading?: boolean
  children: ReactNode
}) {
  const id = useId()
  return (
    <section className="panel" aria-labelledby={id} aria-busy={loading || undefined}>
      <div className="panel-head"><h2 id={id}>{title}</h2>{actions}</div>
      <div className="panel-body">{loading ? <Skeleton lines={3} /> : children}</div>
    </section>
  )
}
