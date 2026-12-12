/* Port-forward notices: which ports still need a router forward and whether each one
   works. Rows come from `GET /api/system/forwards` and carry only app id, port/proto, state and a label —
   never an address or a domain. Every row not verified by StackHull gets a hand-tick (needed for UDP, and a way
   out when a TCP port cannot be proven from here), which toggles both ways; a ticked row is "done" and
   never shown as broken. Hidden when there is nothing to show. */
import { useState } from 'react'
import { api, type Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { Button } from '../../components/ui/Button'
import { Panel } from '../../components/ui/Panel'
import { Badge, StatusDot, type Tone } from '../../components/ui/Badge'

type Row = Schemas['ForwardOut']
type Cell = Schemas['CellOut']

const FAMILIES = [['v4', 'IPv4'], ['v6', 'IPv6']] as const
const VANTAGES = [['hairpin', 'VPN off'], ['tunnel', 'VPN on']] as const

const INSIDE_NOTE = 'proved from inside the network; outside traffic not tested'

/** One matrix cell's word and tone. A tunnel-vantage proof is the outside path (green); a hairpin proof is
    only from inside, so it gets its own word and tone and a note. A missing cell is `unknown`. */
function cellState(c: Cell | undefined): { text: string; tone: Tone; note?: string } {
  if (!c) return { text: 'unknown', tone: 'info' }
  switch (c.state) {
    case 'verified':
      return c.vantage === 'tunnel'
        ? { text: 'verified (outside)', tone: 'ok' }
        : { text: 'verified (inside)', tone: 'accent', note: INSIDE_NOTE }
    case 'config_ok':
      return { text: 'config ok', tone: 'info' }
    case 'config_bad':
      return { text: 'config bad', tone: 'fail' }
    case 'failed':
      return { text: 'failed', tone: 'fail' }
    case 'inconclusive':
      return { text: 'inconclusive', tone: 'warn' }
    case 'no_vantage':
      return { text: 'no vantage', tone: 'info' }
    default:
      return { text: 'unknown', tone: 'info' }
  }
}

/** The 2x2 probe matrix (rows IPv4/IPv6, columns VPN off/on). Stacks to one column on a phone (CSS). */
function CellMatrix({ f, name }: { f: Row; name: string }) {
  const cells = f.cells ?? []
  return (
    <div className="fwd-matrix" role="group" aria-label={`${name} probe results`}>
      {FAMILIES.map(([fam, fl]) =>
        VANTAGES.map(([v, vl]) => {
          const c = cells.find((x) => x.family === fam && x.vantage === v)
          const st = cellState(c)
          const reason = [st.note, c?.reason ? c.reason.replace(/_/g, ' ') : ''].filter(Boolean).join('; ')
          return (
            <span key={`${fam}-${v}`} className="fwd-cell" role="img" title={reason || st.text}
              aria-label={`${name} ${fl}, ${vl}: ${st.text}${reason ? `, ${reason}` : ''}`}>
              <span className="fwd-cell-axis" aria-hidden="true">{fl}, {vl}</span>
              <Badge tone={st.tone} dot>{st.text}</Badge>
            </span>
          )
        }),
      )}
    </div>
  )
}

/** The word beside the dot; the API's own label wins for a verified row (outside vs inside). */
function forwardState(f: Row): { text: string; tone: Tone } {
  switch (f.state) {
    case 'verified':
      return { text: f.label ?? (f.vantage === 'inside' ? 'verified from inside' : 'verified from outside'), tone: 'ok' }
    case 'broken':
      return { text: 'broken', tone: 'fail' }
    case 'done':
      return { text: 'ticked off by hand', tone: 'ok' }
    default:
      if (f.reason === 'no_vantage') return { text: "not confirmed — can't test from here", tone: 'info' }
      return f.verifiable ? { text: 'needs forward', tone: 'warn' } : { text: 'unverifiable', tone: 'info' }
  }
}

/** The panel refreshes when the operator comes back to the dashboard. */
const REFRESH_ON_FOCUS = { focusRefresh: true } as const

export function ForwardsPanel() {
  const fw = useApi<Schemas['ForwardsOut']>('/api/system/forwards', REFRESH_ON_FOCUS)
  // A hand-tick's local answer belongs to the answer it was made on: a refetched `fw.data` (focus refresh,
  // reload) replaces it with the server's fresh rows, exactly as the old focus hook did.
  const [edited, setEdited] = useState<{ from: Schemas['ForwardsOut'] | undefined; rows: Row[] } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  const list = edited && edited.from === fw.data ? edited.rows : fw.data?.forwards ?? []
  if (list.length === 0) return null

  const tick = async (f: Row, done: boolean) => {
    setBusy(f.id)
    setError(null)
    try {
      const out = await api<Schemas['ForwardsOut']>(`/api/system/forwards/${f.app}/${f.port}/${f.proto}`, {
        method: 'PUT',
        body: { done },
      })
      setEdited({ from: fw.data, rows: out.forwards })
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  const openRows = list.filter((f) => f.state === 'open')
  const confirmAll = async () => {
    setBusy('*')
    setError(null)
    try {
      let out: Schemas['ForwardsOut'] | null = null
      for (const f of openRows) {
        out = await api<Schemas['ForwardsOut']>(`/api/system/forwards/${f.app}/${f.port}/${f.proto}`, {
          method: 'PUT',
          body: { done: true },
        })
      }
      if (out) setEdited({ from: fw.data, rows: out.forwards })
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <Panel title="Port forwards">
      <ul className="checks">
        {list.map((f) => {
          const s = forwardState(f)
          const name = `${f.app} ${f.port}/${f.proto}`
          return (
            <li key={f.id} data-status={s.tone === 'fail' ? 'fail' : s.tone === 'ok' ? 'ok' : 'warn'}>
              <StatusDot tone={s.tone} /> {name}: {s.text}
              {f.need === 'optional' && ' (optional)'}
              {(f.cells ?? []).length > 0 && <CellMatrix f={f} name={name} />}
              {/* Any row StackHull has not verified can be ticked by hand: a verifiable port may still be
                  unprovable from here (no tunnel vantage, no hairpin), and it must not nag forever. */}
              {f.state !== 'verified' && (
                <Button size="sm" aria-label={`${f.state === 'done' ? 'Untick' : 'Tick'} ${name}`}
                  disabled={busy === f.id} onClick={() => void tick(f, f.state !== 'done')}>
                  {f.state === 'done' ? 'Untick' : 'Tick'}
                </Button>
              )}
            </li>
          )
        })}
      </ul>
      {openRows.length > 0 && (
        <Button size="sm" disabled={busy !== null} onClick={() => void confirmAll()}>
          Mark all confirmed
        </Button>
      )}
      {error && <p role="alert">{error}</p>}
    </Panel>
  )
}
