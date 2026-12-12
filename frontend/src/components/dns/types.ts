import type { Schemas } from '../../api/client'
import { DNS_OWNER } from '../../lib/naming'
import { PRODUCT_NAME } from '../../lib/brand'

export type DnsStatus = Schemas['DnsStatus']
export type DnsPlan = Schemas['DnsPlan']
export type PlanItem = Schemas['DnsPlanItemOut']
export type Pending = Schemas['DnsPendingOut']
export type Manual = Schemas['DnsManualOut']
export type Suggestion = Schemas['DnsSuggestion']
export type ImportOut = Schemas['DnsImportOut']
export type Backup = Schemas['DnsBackupOut']
export type RunOut = Schemas['DnsRunOut']
export type Mode = 'off' | 'review' | 'auto'

export const OWNER_LABEL: Record<string, string> = { [DNS_OWNER]: PRODUCT_NAME, manual: 'manual', foreign: `not ${PRODUCT_NAME}` }

/** The record's families, from its type. */
export const families = (type: string): string[] => (type === 'A' ? ['v4'] : type === 'AAAA' ? ['v6'] : [])

/** What the plan says will happen to this item. */
export function statusOf(i: PlanItem): string {
  if (i.class === 'kept') return 'in sync'
  if (i.class === 'listed') return 'listed only'
  if (i.class === 'review') return 'waits for review'
  return i.action === 'create' ? 'will create' : i.action === 'update' ? 'will update' : i.action
}
