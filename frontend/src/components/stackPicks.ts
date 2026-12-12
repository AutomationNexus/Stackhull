/* What a stack's checklist ticks and which members exclude each other; the install dialog and the setup
   wizard's Apps step share it. A member of an exclusive switch group (the desk servers: only one of them can be
   installed) is picked through a radio set, so it never starts ticked unless it is the stack's core app. */
import type { Schemas } from '../api/client'

type Stack = Schemas['StackOut']
export type Member = Stack['members'][number]

/** The exclusive switch group of a member, if it has one. */
export const exclusive = (m: Member) => (m.switch?.exclusive ? m.switch : null)

/** The id of the installed member that holds `m`'s exclusive group, so `m` cannot be installed; null when none does. */
export function holderOf(stack: Stack, m: Member): string | null {
  const g = exclusive(m)
  if (!g) return null
  const held = g.installed_member && g.installed_member !== m.id ? g.installed_member : null
  return held ?? stack.members.find((x) => x.installed && x.id !== m.id && exclusive(x)?.group === g.group)?.id ?? null
}

/** The members the install dialog ticks first: the core apps that are not installed (and not held by a rival).
    With no domain it leaves out an app that needs one and one that only prefers such an app. */
export const corePicks = (stack: Stack): string[] =>
  stack.members
    .filter((m) => m.core && !m.installed && !m.needs_domain && !m.skip_without_domain && !holderOf(stack, m))
    .map((m) => m.id)

/** The ids of the members that cannot be installed now: not installed, and they need a domain the host has not got.
    A pick of one is a 422, so a pick that predates the host losing its domain is dropped before it is sent. */
export const needDomain = (stacks: Stack[]): Set<string> =>
  new Set(stacks.flatMap((s) => s.members.filter((m) => !m.installed && m.needs_domain).map((m) => m.id)))

/** A member whose checklist row shows a warning: a new install that is not blocked and has a risk, on a LAN port or on a
    domain with no sign-in in front of it. */
export const warned = (m: Member): boolean => !m.installed && !m.needs_domain && (m.lan_risks ?? []).length > 0

/** The ids of `picks` whose row shows a warning: exactly the apps the install sends in `acknowledge`. The warning is
    on the row whether the box is ticked or not, so a pick was always made with it in view. */
export const acknowledged = (stacks: Stack[], picks: readonly string[]): string[] =>
  stacks.flatMap((s) => s.members.filter((m) => warned(m) && picks.includes(m.id)).map((m) => m.id))

/** The not-installed members of each exclusive group of the stack, by group id. */
export function exclusiveGroups(stack: Stack): Map<string, Member[]> {
  const groups = new Map<string, Member[]>()
  for (const m of stack.members) {
    const g = exclusive(m)
    if (g && !m.installed) groups.set(g.group, [...(groups.get(g.group) ?? []), m])
  }
  return groups
}
