import type { Schemas } from '../../api/client'

/** Available apps by manifest group; `builtin` is left out and `custom` is listed from its own API. */
export function groupApps(apps: Schemas['AppSummary'][] = []): Map<string, Schemas['AppSummary'][]> {
  const groups = new Map<string, Schemas['AppSummary'][]>()
  for (const a of apps) {
    if (a.group !== 'builtin' && a.group !== 'custom') groups.set(a.group, [...(groups.get(a.group) ?? []), a])
  }
  return groups
}

/** The store search: a case-insensitive substring of any of the app's words; an empty query matches all. */
export function matches(query: string, ...words: string[]): boolean {
  const q = query.trim().toLowerCase()
  return q === '' || words.some((w) => w.toLowerCase().includes(q))
}

type Group = Schemas['SwitchGroupOut']

/** What the store says of one app that belongs to a switch group. */
export interface Membership {
  group: Group
  /** The installed member that blocks this app's install: set when exactly one other member is installed. */
  holder: string | null
  /** A Switch from `holder` is possible now (not parked, no switch running, and the app lists `holder` as a source). */
  canSwitch: boolean
  /** Why there is no Switch, when the reason is something the operator can act on. */
  note: string | null
}

/** The switch-group membership of each app id (an app is in at most one group). `apps` supplies `can_switch_from`. */
export function memberships(groups: Group[] = [], apps: Schemas['AppSummary'][] = []): Map<string, Membership> {
  const out = new Map<string, Membership>()
  for (const g of groups) {
    for (const m of g.members) {
      const others = g.installed.filter((i) => i !== m)
      const holder = g.exclusive && !g.installed.includes(m) && others.length === 1 ? others[0] : null
      const sources = apps.find((a) => a.id === m)?.switch?.can_switch_from
      let note: string | null = null
      if (holder && g.parked.includes(m)) note = `${m} is parked after a switch: roll it back or finalize it on its app page.`
      else if (holder && g.active_switch !== null) note = `A switch of the ${g.title} is running.`
      const canSwitch = holder !== null && note === null && !!sources?.includes(holder)
      out.set(m, { group: g, holder, canSwitch, note })
    }
  }
  return out
}

/** Why an exclusive group's other member cannot be installed while `holder` is: the Store's card note and the stack dialog's. */
export const onlyOneNote = (title: string, holder: string) => `Only one ${title} at a time: ${holder} is installed. Switch instead.`

/** The warning of a grandfathered install of more than one member of an exclusive group. */
export const dualWarning = (g: Group) =>
  `${g.installed.join(' and ')} are both installed, but only one ${g.title} at a time is supported. Remove one of them; a switch needs a single installed member.`

type Stack = Schemas['StackOut']

/** A stack's title; its id when `/api/stacks` is unavailable or does not know it, so a page never blanks. */
export const stackTitle = (id: string, stacks?: Stack[]) => stacks?.find((s) => s.id === id)?.title ?? id

/** What an app's "Stack" line shows: `builtin` and `custom` belong to no stack. */
export function stackLabel(group: string, stacks?: Stack[]): string {
  if (group === 'builtin') return 'Built in'
  if (group === 'custom') return 'Custom'
  return stackTitle(group, stacks)
}

/** Entries keyed by stack id in `/api/stacks` order; an id the list does not know follows, in first-seen order. */
export function inStackOrder<T>(entries: Map<string, T>, stacks: Stack[] = []): [string, T][] {
  const known = stacks.filter((s) => entries.has(s.id)).map((s) => s.id)
  const rest = [...entries.keys()].filter((k) => !known.includes(k))
  return [...known, ...rest].map((k) => [k, entries.get(k) as T])
}
