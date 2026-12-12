import type { Schemas } from '../../api/client'
import { StatusDot, type Tone } from '../ui/Badge'

type Check = Schemas['CheckOut']

const HARD = ['storage.same_device', 'storage.hardlink']
const TONE: Record<string, Tone> = { ok: 'ok', warn: 'warn', fail: 'fail' }

interface Props {
  checks: Check[]
  /** The remedy to show for a check; the API's own hint unless a caller words it differently. */
  remedy?: (c: Check) => string | null
}

/**
 * The storage checks: each one a StatusDot beside its id, status word and message, with its
 * remedy; then the hardlink badge (ok only when both hardlink checks pass). The wizard's Storage step
 * places this too, with its own remedy wording.
 */
export function StorageChecks({ checks, remedy = (c) => c.hint }: Props) {
  const hard = checks.filter((c) => HARD.includes(c.id))
  const bad = hard.find((c) => c.status !== 'ok')
  const state = bad ? 'fail' : hard.length === 2 ? 'ok' : 'unknown'
  return (
    <>
      <ul className="check-rows" aria-label="Storage checks">
        {checks.map((c) => (
          <li key={c.id} data-status={c.status}>
            <StatusDot tone={TONE[c.status] ?? 'info'} />
            <span>{`${c.id}: ${c.status}, ${c.summary}`}{remedy(c) && <span className="muted">{` (${remedy(c)})`}</span>}</span>
          </li>
        ))}
      </ul>
      <p className="hardlinks" data-hardlinks={state}>
        <StatusDot tone={state === 'ok' ? 'ok' : state === 'fail' ? 'fail' : 'info'} />
        {bad ? (remedy(bad) ?? bad.summary) : state === 'ok' ? 'Hardlinks: OK' : 'Hardlinks: not checked'}
      </p>
    </>
  )
}
