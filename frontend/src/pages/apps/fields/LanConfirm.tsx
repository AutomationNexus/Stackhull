import { useId } from 'react'
import { Button } from '../../../components/ui/Button'

/** What a held save asks to confirm: the 409's paths, and the exact body that was refused. */
export interface LanHold { paths: string[]; body: Record<string, unknown> }

/**
 * The inline confirm for a new LAN subnet that holds the StackHull network (the 409). Every entry named by the
 * refusal's `vpn.lan_subnets[<i>]` path is shown by its value in the refused body, so what is confirmed is what was sent.
 * Focus starts on Cancel, the least destructive button, so a repeated Enter cannot acknowledge the guardrail unread;
 * Escape is Cancel. The form decides where focus goes next.
 */
export function LanConfirm({ paths, subnets, busy = false, onConfirm, onCancel }: {
  paths: string[]
  subnets: string[]
  busy?: boolean
  onConfirm: () => void
  onCancel: () => void
}) {
  const why = useId()
  const many = paths.length > 1
  return (
    <div className="nu-confirm" role="alertdialog" aria-label="Confirm the LAN subnets?" aria-describedby={why}
      onKeyDown={(e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); onCancel() } }}>
      <ul className="nu-confirm-list" aria-label="LAN subnets to confirm">
        {paths.map((p, i) => <li key={`${i}:${p}`}><code>{entry(p, subnets)}</code></li>)}
      </ul>
      <p id={why}>
        {many ? 'Traffic to these subnets skips the VPN: every app whose StackHull address is inside one of them would bypass the tunnel.'
          : 'Traffic to this subnet skips the VPN: every app whose StackHull address is inside it would bypass the tunnel.'}
      </p>
      <div className="actions row">
        <Button size="sm" variant="primary" disabled={busy} onClick={onConfirm}>Confirm and save</Button>
        <Button size="sm" variant="ghost" autoFocus onClick={onCancel}>Cancel</Button>
      </div>
    </div>
  )
}

/** The value a `vpn.lan_subnets[<i>]` path points at; the path itself when it names no entry of the refused list. */
function entry(path: string, subnets: string[]): string {
  const at = /\[(\d+)\]$/.exec(path)
  return (at && subnets[Number(at[1])]) || path
}
