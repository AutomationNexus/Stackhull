// Badge and StatusDot: colour is never the only cue — a dot sits next to its word, and a
// standalone dot takes a label so it is announced as an image instead of vanishing.
import type { ReactNode } from 'react'

export type Tone = 'ok' | 'warn' | 'fail' | 'info' | 'accent'

export function StatusDot({ tone = 'info', label }: { tone?: Tone; label?: string }) {
  return (
    <span className="dot" data-tone={tone} role={label ? 'img' : undefined} aria-label={label}
      aria-hidden={label ? undefined : true} />
  )
}

export function Badge({ tone, dot = false, children }: { tone?: Tone; dot?: boolean; children: ReactNode }) {
  return (
    <span className="badge" data-tone={tone}>
      {dot && <StatusDot tone={tone} />}
      {children}
    </span>
  )
}
