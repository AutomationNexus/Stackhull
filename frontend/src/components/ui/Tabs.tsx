// Tabs: role=tablist with manual activation. Arrows move focus (wrapping), Home/End jump,
// Enter or Space selects. The selected tab is the only one in the Tab order.
import { useRef, type KeyboardEvent, type ReactNode } from 'react'

export type TabItem = { id: string; label: ReactNode }

export function Tabs({ label, tabs, value, onChange, idPrefix }: {
  label: string
  tabs: TabItem[]
  value: string
  onChange: (id: string) => void
  /** Optional id stem so each tab gets `id={`${idPrefix}-tab-${id}`}` that a panel can point at. */
  idPrefix?: string
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const focus = (i: number) => {
    if (!tabs.length) return
    refs.current[((i % tabs.length) + tabs.length) % tabs.length]?.focus()
  }
  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    if (e.key === 'ArrowRight') { e.preventDefault(); focus(i + 1) }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); focus(i - 1) }
    else if (e.key === 'Home') { e.preventDefault(); focus(0) }
    else if (e.key === 'End') { e.preventDefault(); focus(tabs.length - 1) }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onChange(tabs[i].id) }
  }
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((t, i) => (
        <button key={t.id} ref={(el) => { refs.current[i] = el }} type="button" role="tab"
          id={idPrefix ? `${idPrefix}-tab-${t.id}` : undefined}
          aria-selected={t.id === value} tabIndex={t.id === value ? 0 : -1}
          onKeyDown={(e) => onKeyDown(e, i)} onClick={() => onChange(t.id)}>{t.label}</button>
      ))}
    </div>
  )
}
