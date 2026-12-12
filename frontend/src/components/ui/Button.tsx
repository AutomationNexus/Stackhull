// Button: outlined by default, accent primary, danger and ghost variants. Busy keeps its
// label and reports aria-busy while refusing clicks; icon-only buttons take their name from aria-label.
import type { ButtonHTMLAttributes, ReactNode } from 'react'

export function Button({ variant = 'secondary', size, block = false, icon, busy = false, children,
  className = '', ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: 'secondary' | 'primary' | 'danger' | 'ghost'
    size?: 'sm'
    block?: boolean
    icon?: ReactNode
    busy?: boolean
  }) {
  const cls = ['btn', variant !== 'secondary' && `btn-${variant}`, size === 'sm' && 'btn-sm',
    block && 'btn-block', icon && children == null && 'btn-icon', className].filter(Boolean).join(' ')
  return (
    <button {...rest} type={rest.type ?? 'button'} className={cls} aria-busy={busy || undefined}
      disabled={rest.disabled || busy}>
      {icon}{children}
    </button>
  )
}
