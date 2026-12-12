// KeyValue: a description list of muted terms and tabular values.
import { Fragment, type ReactNode } from 'react'

export function KeyValue({ items, label }: { items: { term: string; value: ReactNode }[]; label?: string }) {
  return (
    <dl className="kv" aria-label={label}>
      {items.map((item) => (
        <Fragment key={item.term}>
          <dt>{item.term}</dt>
          <dd>{item.value}</dd>
        </Fragment>
      ))}
    </dl>
  )
}
