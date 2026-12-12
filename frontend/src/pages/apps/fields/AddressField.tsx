import { useState } from 'react'
import type { Schemas } from '../../../api/client'
import { portText } from '../../../components/exposure'
import { SIGNIN_PRODUCT } from '../../../lib/naming'
import { Button } from '../../../components/ui/Button'
import { message } from './model'

interface Props {
  name: string
  view: Schemas['ExposureOut']
  busy: boolean
  /** Move the app; the panel follows the job it queues. */
  onMove: (exposure: string, acknowledge: string[]) => Promise<void>
}

const TITLE: Record<string, string> = { internal: 'Internal', lan: 'LAN port', domain: 'Domain' }
const MEANING: Record<string, string> = {
  internal: 'Only other apps on the StackHull network can reach it.',
  lan: 'A port on this server, plain http: anyone on your network can open it, and it skips the StackHull sign-in.',
  domain: 'Reachable from the internet through the StackHull edge.',
}

/** The one-line result of a move, as the server planned it (never guessed here). */
function signinNote(option: Schemas['ExposureOptionOut']): string {
  if (option.signin === SIGNIN_PRODUCT) return 'On your domain behind StackHull sign-in.'
  if (option.exposure === 'domain') {
    return 'On your domain with its own login (StackHull sign-in can be turned on with the Login switch).'
  }
  if (option.signin === 'own') return 'On a LAN port with its own login: the StackHull sign-in is skipped there.'
  return 'Internal only: nothing is published and no route is made.'
}

function address(option: Schemas['ExposureOptionOut']): string | null {
  if (option.url) return option.url
  return option.lan_port ? `http://<this server>:${option.lan_port}` : null
}

/**
 * The sentence for a `forward: required` port a move to `internal` would close: at internal the port cannot
 * work, so the operator must stay on LAN/domain. The server's `internal_ports_closed` sentence is used when it sent
 * one; otherwise a plain sentence naming the ports. Null for any other landing, and for no such port.
 */
function forwardNotice(option: Schemas['ExposureOptionOut']): string | null {
  if (option.exposure !== 'internal') return null
  const required = (option.would_close ?? []).filter((p) => p.forward === 'required')
  if (required.length === 0) return null
  const said = option.messages?.internal_ports_closed
  if (said) return said
  const names = required.map((p) => `${p.container} ${p.container_port}/${p.proto}`).join(', ')
  return `${names} ${required.length === 1 ? 'needs' : 'need'} a router forward, so ${required.length === 1 ? 'it' : 'they'} cannot work while internal: choose LAN or Domain instead.`
}

/** One short list of the ports an option publishes (or stops publishing); nothing at all for an empty list. */
function PortList({ id, label, ports }: { id: string; label: string; ports: readonly Schemas['PortOut'][] }) {
  if (ports.length === 0) return null
  return (
    <div className="port-facts" id={id}>
      <p className="field-help">{label}</p>
      <ul className="port-list">
        {ports.map((p, i) => <li key={`${p.container}-${p.container_port}-${p.proto}-${i}`}>{portText(p)}</li>)}
      </ul>
    </div>
  )
}

/**
 * The Address control in App -> Settings: a native radio group of the exposures the app can have, each with
 * what it means and its address, the sign-in the server planned, and the risks of a risky move as a checkbox. A move
 * that the server refuses (no domain, a LAN port with no login) is disabled with the server's own sentence.
 */
export function AddressField({ name, view, busy, onMove }: Props) {
  const [chosen, setChosen] = useState(view.exposure)
  const [ack, setAck] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const option = view.options.find((o) => o.exposure === chosen) ?? view.options[0]
  const moves = option.exposure !== view.exposure
  const risks = moves ? option.risks : []
  const ready = moves && !option.refusal && (risks.length === 0 || ack)

  async function move() {
    setError(null)
    setPending(true)
    try {
      await onMove(option.exposure, risks.length > 0 ? [view.app] : [])
      setAck(false)
    } catch (e) {
      setError(message(e))
    } finally {
      setPending(false)
    }
  }

  return (
    <fieldset className="field-group" aria-describedby="address-help">
      <legend>Address</legend>
      <p className="field-help" id="address-help">Where the app is reachable, and who has to sign in.</p>
      <div className="address-options">
        {view.options.map((o) => {
          const id = `address-${view.app}-${o.exposure}`
          const note = address(o)
          // the chosen option's risk box already carries this sentence; say it where the acknowledgement is, once
          const forward = o.exposure === option.exposure && risks.includes('internal_ports_closed') ? null : forwardNotice(o)
          const lists = [
            (o.published ?? []).length > 0 && `${id}-publishes`,
            (o.would_close ?? []).length > 0 && `${id}-closes`,
            forward && `${id}-forward`,
          ].filter(Boolean)
          return (
            <div className="address-option" key={o.exposure}>
              <input type="radio" id={id} name={`address-${view.app}`} value={o.exposure}
                checked={o.exposure === option.exposure} disabled={busy || !!o.refusal}
                aria-describedby={[`${id}-meaning`, ...lists].join(' ')} onChange={() => { setChosen(o.exposure); setAck(false) }} />
              <label htmlFor={id}>{`${TITLE[o.exposure] ?? o.exposure}${o.current ? ' (current)' : ''}`}</label>
              <p className="field-help" id={`${id}-meaning`}>
                {MEANING[o.exposure] ?? ''}{note ? ` ${note}` : ''}
              </p>
              <PortList id={`${id}-publishes`} label="Publishes:" ports={o.published ?? []} />
              <PortList id={`${id}-closes`} label="Stops publishing:" ports={o.would_close ?? []} />
              {forward && <p className="field-help port-note" role="note" id={`${id}-forward`}>{forward}</p>}
              {o.refusal && <p className="field-help" role="note">{o.refusal}</p>}
            </div>
          )
        })}
      </div>
      <p role="status" data-tone={option.signin === 'own' ? 'warn' : undefined}>{signinNote(option)}</p>
      {risks.length > 0 && (
        <div className="confirm-box">
          {/* the box always keeps its text: the checkbox never stands alone. For internal_ports_closed that is the forward notice when the closed port needs a forward. */}
          {risks.map((code) => (
            <p key={code}>{(code === 'internal_ports_closed' ? forwardNotice(option) : null) ?? option.messages[code] ?? code}</p>
          ))}
          <label>
            <input type="checkbox" checked={ack} disabled={busy || pending} onChange={(e) => setAck(e.target.checked)} />
            {' I understand the risk of moving it here.'}
          </label>
        </div>
      )}
      {moves && <p className="field-help">{`Moving it restarts ${name} once while its ports and route change.`}</p>}
      {error && <p role="alert">{error}</p>}
      <div className="actions row">
        <Button size="sm" variant="primary" disabled={busy || pending || !ready} onClick={() => void move()}>
          {risks.length > 0 ? 'Move anyway' : 'Move'}
        </Button>
      </div>
    </fieldset>
  )
}
