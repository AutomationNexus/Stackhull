import { useId, useState } from 'react'
import type { Schemas } from '../../../api/client'
import { portText } from '../../../components/exposure'
import { Button } from '../../../components/ui/Button'
import { message } from './model'

interface Props {
  /** The app id (the acknowledgement names it, as the picker's does). */
  app: string
  name: string
  /** `ExposureOut.legacy_ports`, exactly as the API sent them. Empty renders nothing. */
  ports: readonly Schemas['LegacyPortOut'][]
  /** The `lan` option of the same exposure view: its risks and its refusal, never a guess. Absent: no move is offered. */
  lan?: Schemas['ExposureOptionOut']
  busy: boolean
  onClose: () => Promise<void>
  onMove: (exposure: string, acknowledge: string[]) => Promise<void>
}

/**
 * The notice for an internal app whose host ports are still open from before the upgrade. Pure: it renders the
 * props it is given and asks its callbacks to act, so the Settings Access panel and (later) the Needs-attention panel
 * mount the same one with no second fetch. It keeps no state that outlives the reload that removes it.
 */
export function LegacyPorts({ app, name, ports, lan, busy, onClose, onMove }: Props) {
  const heading = useId()
  const [acked, setAcked] = useState<string | null>(null) // the risk list the box was ticked for
  const [pending, setPending] = useState<'close' | 'move' | null>(null)
  const [error, setError] = useState<string | null>(null)
  if (ports.length === 0) return null

  const refused = lan?.refusal ?? null
  const risks = lan && !refused ? lan.risks : []
  // an acknowledgement belongs to the risks the operator read: a reload that changes the list leaves the box unticked
  const ack = acked === risks.join(' ')
  const idle = !busy && pending === null

  async function run(kind: 'close' | 'move', act: () => Promise<void>) {
    setError(null)
    setPending(kind)
    try {
      await act()
      setAcked(null)
    } catch (e) {
      setError(message(e))
    } finally {
      setPending(null)
    }
  }

  return (
    <section className="legacy-ports" aria-labelledby={heading}>
      <h3 id={heading}>Legacy host ports</h3>
      <p className="field-help">
        {`These ports on this server are open from before the upgrade. ${name} is internal, so nothing else is published. Closing them redeploys ${name}, so it restarts once.`}
      </p>
      <ul className="port-list">
        {ports.map((p, i) => (
          <li key={`${p.container}-${p.container_port}-${p.proto}-${p.host_port ?? i}`}>
            {portText(p)}{p.forward === 'required' ? ', forward required' : ''}
          </li>
        ))}
      </ul>
      {refused ? (
        <p className="field-help port-note" role="note">
          {`${refused}${/[.!?]$/.test(refused) ? '' : '.'} Choose Domain in the Address options above to keep ${name} reachable from outside.`}
        </p>
      ) : risks.length > 0 && (
        <div className="confirm-box">
          {risks.map((code) => <p key={code}>{lan?.messages[code] ?? code}</p>)}
          <label>
            <input type="checkbox" checked={ack} disabled={!idle} onChange={(e) => setAcked(e.target.checked ? risks.join(' ') : null)} />
            {' I understand the risk of moving it here.'}
          </label>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="actions row">
        <Button size="sm" variant="secondary" disabled={!idle} busy={pending === 'close'}
          onClick={() => void run('close', onClose)}>
          Close ports
        </Button>
        {lan && (
          <Button size="sm" variant="primary" disabled={!idle || !!refused || (risks.length > 0 && !ack)} busy={pending === 'move'}
            onClick={() => void run('move', () => onMove('lan', risks.length > 0 ? [app] : []))}>
            Move to LAN
          </Button>
        )}
      </div>
    </section>
  )
}
