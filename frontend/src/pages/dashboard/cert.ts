/* Certificate figures: the `CertExpiryTile` logic moved into the counter row, so the
   tile component and its test are gone. */
import type { Schemas } from '../../api/client'

export type CertLevel = 'ok' | 'warn' | 'bad'

/**
 * Amber under 30 days, red under 7 days or when the certificate failed. A still-valid
 * certificate whose last issue or renewal failed stays `active` with a `last_error`, so that is at least
 * amber: it serves today but will not renew until the error is fixed.
 */
export function certLevel(c: Pick<Schemas['CertOut'], 'days_left' | 'status' | 'last_error'>): CertLevel {
  if (c.status === 'failed' || (c.days_left !== null && c.days_left < 7)) return 'bad'
  if (c.last_error) return 'warn'
  return c.days_left !== null && c.days_left < 30 ? 'warn' : 'ok'
}

/**
 * The counter's one certificate: a failed one first (it needs the operator now, whatever its expiry
 * says), then one whose last issue failed, then the fewest days left, then — when no row
 * carries an expiry — the first row.
 */
export function soonest(certs: Schemas['CertOut'][] | undefined): Schemas['CertOut'] | undefined {
  const list = certs ?? []
  const failed = list.find((c) => c.status === 'failed') ?? list.find((c) => c.last_error)
  if (failed) return failed
  let best: Schemas['CertOut'] | undefined
  for (const c of list) {
    if (c.days_left === null) continue
    if (!best || c.days_left < (best.days_left ?? Infinity)) best = c
  }
  return best ?? list[0]
}
