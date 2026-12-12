// Alert: a banner takes the tone of its content, so a warning cannot be rendered in the ok
// tone — `tone` is required. Fail announces assertively; every other tone is a polite status.
import type { ReactNode } from 'react'

export type AlertTone = 'ok' | 'warn' | 'fail' | 'info' | 'neutral'

export function Alert({ tone, role, label, className = '', children }: {
  tone: AlertTone
  role?: 'status' | 'alert'
  label?: string
  className?: string
  children: ReactNode
}) {
  const cls = ['alert', className].filter(Boolean).join(' ')
  return (
    <p className={cls} role={role ?? (tone === 'fail' ? 'alert' : 'status')} data-tone={tone}>
      {label != null && (<><strong>{label}</strong>{' '}</>)}
      {children}
    </p>
  )
}
