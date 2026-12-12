/* Fixtures for the stack API: `StackOut` members and roll-ups as `/api/stacks` returns them. */
import type { Schemas } from '../api/client'

type Member = Schemas['StackMember']
type Stack = Schemas['StackOut']

/** A member as `/api/stacks` returns it for a host with a domain: it installs on `domain`, and nothing needs a domain. */
export const member = (id: string, over: Partial<Member> = {}): Member => ({
  id, name: id, core: false, installed: false, state: 'absent', has_icon: false, switch: null,
  install_exposure: 'domain', needs_domain: false, lan_without_login: false, lan_risks: [], lan_risk_messages: {},
  domain_risk_messages: {}, skip_without_domain: false,
  // no login facts unless a test states them, so a row says nothing about the login
  own_login: false, install_auth_mode: null, login_policy: false, creates_admin: false, ...over,
})

/** The sentence the API words for each LAN risk of an app called `name` (`risk_message` in `exposure_default`). */
export const riskText = (name: string): Record<'no_login' | 'first_visitor_admin' | 'needs_https', string> => ({
  no_login: `${name} has no login of its own, and a LAN port skips the StackHull sign-in: anyone on your network can open it.`,
  first_visitor_admin: `On a LAN port, whoever opens ${name} first creates its administrator, and that can be anyone on your network: create the account right after the install.`,
  needs_https: `${name} needs https and a LAN port is plain http, so its web page may not work properly there: set a domain to use it fully.`,
})

/** The sentence the API words for the first-visitor risk of an app called `name` on a domain. */
export const domainRiskText = (name: string): string =>
  `Anyone on the internet who opens ${name} before you finish its setup becomes its admin. Finish setup right after install.`

/** The same member on a host with no domain: an app that needs one has no exposure to install on. */
export const needsDomain = (id: string, over: Partial<Member> = {}): Member =>
  member(id, { install_exposure: null, needs_domain: true, skip_without_domain: true, ...over })

/** A member that installs as a LAN port with no login of its own: the `no_login` risk, worded as the API words it. */
export const openOnLan = (id: string, over: Partial<Member> = {}): Member =>
  member(id, {
    install_exposure: 'lan', lan_without_login: true, lan_risks: ['no_login'],
    lan_risk_messages: { no_login: riskText(over.name ?? id).no_login }, ...over,
  })

/** A member that installs on a domain with no sign-in in front of it (its own login is the only one): the first visitor
    becomes its admin, so the install needs the acknowledgement as on a LAN port. */
export const openOnDomain = (id: string, over: Partial<Member> = {}): Member =>
  member(id, {
    install_exposure: 'domain', lan_risks: ['first_visitor_admin'],
    lan_risk_messages: { first_visitor_admin: riskText(over.name ?? id).first_visitor_admin },
    domain_risk_messages: { first_visitor_admin: domainRiskText(over.name ?? id) }, ...over,
  })

export const rollup = (over: Partial<Schemas['StackRollup']> = {}): Schemas['StackRollup'] => ({
  installed: 0, total: 0, running: 0, attention: 0, links_ok: 0, links_warn: 0, links_fail: 0, ...over,
})

/** A stack; the roll-up counts follow the members unless `over.rollup` is given. */
export function stack(id: string, title: string, order: number, members: Member[], over: Partial<Stack> = {}): Stack {
  const installed = members.filter((m) => m.installed)
  const running = installed.filter((m) => m.state === 'running').length
  return {
    id, title, blurb: `${title} blurb.`, order, members,
    rollup: rollup({ installed: installed.length, total: members.length, running, attention: installed.length - running }),
    ...over,
  }
}

/** The switch info of a desk-server style exclusive group. */
export const desk = (installed: string | null = null): NonNullable<Member['switch']> => ({
  group: 'remote-desktop', title: 'Desk server', exclusive: true, members: ['betterdesk', 'rustdesk'],
  installed_member: installed, parked_by: null, can_switch_from: [],
})

export const emptyPlan = { rows: [], job_id: null, stack: null }
export const planRow = (app: string, status: Schemas['PlanRow']['status'], position: number, error: string | null = null) => ({
  app, status, position, error, job_id: null,
})
