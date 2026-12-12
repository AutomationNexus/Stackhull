// Toolbar and Segmented: a labelled toolbar row; the segmented control's buttons carry
// aria-pressed so the current choice is exposed without relying on colour.
import type { ReactNode } from 'react'

export function Toolbar({ label, children }: { label: string; children: ReactNode }) {
  return <div className="toolbar" role="toolbar" aria-label={label}>{children}</div>
}

export function Segmented<T extends string>({ label, value, options, onChange }: {
  label: string
  value: T
  options: readonly (readonly [T, string])[]
  onChange: (value: T) => void
}) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map(([v, text]) => (
        <button key={v} type="button" aria-pressed={v === value} onClick={() => onChange(v)}>{text}</button>
      ))}
    </div>
  )
}
