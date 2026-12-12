/* A stack's roll-up line, built from `StackOut.rollup`:
   "3 of 10 installed · 2 running · 1 needs attention · links 4 ok / 1 warn / 0 fail".
   The dots repeat the link tones of `links/linkStatus.ts` and are decorative: every figure has its word. */
import type { Schemas } from '../api/client'
import { StatusDot } from './ui/Badge'

export function StackRollup({ rollup: r }: { rollup: Schemas['StackRollup'] }) {
  return (
    <p className="stack-rollup muted">
      {`${r.installed} of ${r.total} installed · ${r.running} running · `}
      <span>{r.attention > 0 && <StatusDot tone="warn" />}{`${r.attention} needs attention`}</span>
      {' · links '}
      <span className="stack-links">
        <StatusDot tone="ok" />{`${r.links_ok} ok`}
        {' / '}
        <StatusDot tone="warn" />{`${r.links_warn} warn`}
        {' / '}
        <StatusDot tone="fail" />{`${r.links_fail} fail`}
      </span>
    </p>
  )
}
