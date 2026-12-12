// Toast and Toasts: a polite status, or an alert for a failure; dismissible by name.
import type { ReactNode } from 'react'
import { StatusDot, type Tone } from './Badge'
import { X } from './icons'

export function Toast({ tone = 'info', onDismiss, children }: {
  tone?: Tone
  onDismiss?: () => void
  children: ReactNode
}) {
  return (
    <div className="toast" role={tone === 'fail' ? 'alert' : 'status'} data-tone={tone}>
      <StatusDot tone={tone} />
      <span>{children}</span>
      {onDismiss && (
        <button type="button" className="btn-ghost btn-icon" aria-label="Dismiss notification" onClick={onDismiss}>
          <X />
        </button>
      )}
    </div>
  )
}

export function Toasts({ label = 'Notifications', className = '', children }: {
  label?: string
  className?: string
  children: ReactNode
}) {
  return <div className={`toasts ${className}`.trim()} role="region" aria-label={label}>{children}</div>
}
