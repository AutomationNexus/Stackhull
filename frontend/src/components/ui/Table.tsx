// Table: compact, sticky-header, sortable. The sort is controlled by the caller; the header
// button sorts on Enter and Space (it is a native button) and aria-sort names the current direction.
import type { ReactNode } from 'react'
import { EmptyState } from './EmptyState'

export type SortDir = 'asc' | 'desc'
export type Column<T> = {
  key: string
  label: ReactNode
  num?: boolean
  sort?: boolean
  render?: (row: T) => ReactNode
}

export function Table<T>({ columns, rows, sort, onSort, caption, label, empty = 'Nothing to show', rowKey }: {
  columns: Column<T>[]
  rows: T[]
  sort?: { key: string; dir: SortDir }
  onSort?: (key: string, dir: SortDir) => void
  caption?: string
  /** Names the scrollable wrapper as a region; falls back to the caption. */
  label?: string
  empty?: string
  rowKey?: (row: T, index: number) => string
}) {
  const value = (row: T, c: Column<T>) =>
    c.render ? c.render(row) : String((row as Record<string, unknown>)[c.key] ?? '')
  // the wrapper scrolls sideways, so it is a Tab stop; a name makes it a region a screen reader can announce.
  const region = label ?? caption

  return (
    <div className="table-wrap" tabIndex={0} {...(region ? { role: 'region', 'aria-label': region } : {})}>
      <table className="table">
        {caption && <caption>{caption}</caption>}
        <thead>
          <tr>
            {columns.map((c) => {
              const dir = sort?.key === c.key ? sort.dir : undefined
              const ariaSort = dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : 'none'
              return (
                <th key={c.key} className={c.num ? 'num' : undefined} aria-sort={c.sort ? ariaSort : undefined}>
                  {c.sort && onSort
                    ? <button type="button" onClick={() => onSort(c.key, dir === 'asc' ? 'desc' : 'asc')}>{c.label}</button>
                    : c.label}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr><td colSpan={columns.length} className="wrap"><EmptyState title={empty} /></td></tr>
          ) : rows.map((row, i) => (
            <tr key={rowKey ? rowKey(row, i) : i}>
              {columns.map((c) => <td key={c.key} className={c.num ? 'num' : undefined}>{value(row, c)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
