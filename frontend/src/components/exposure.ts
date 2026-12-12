/* Where a NEW install of an app will live and what that means: the words the install dialog, the stack
   checklist and the setup wizard share, so the same fact is always said the same way. */
import type { Schemas } from '../api/client'

const FAMILY: Record<string, string> = { v4: 'IPv4', v6: 'IPv6' }

/** One published port as the panel says it: container, container port/proto, and the host port and address
    families the API sent. Exactly what the server sent; nothing is invented for a field it left out. */
export function portText(p: Schemas['PortOut'] | Schemas['LegacyPortOut']): string {
  const host = p.host_port != null ? ` on host ${p.host_port}` : ''
  const families = 'families' in p && p.families?.length ? ` (${p.families.map((f) => FAMILY[f] ?? f).join('/')})` : ''
  return `${p.container} ${p.container_port}/${p.proto}${host}${families}`
}

/** Why an app cannot be installed on a host with no domain. */
export const NEEDS_DOMAIN = 'Needs a domain'

/** What a new install puts at risk: the codes the API names in `lan_risks`. On a LAN port any of the
    three; on a domain with no StackHull sign-in in front of the app (its own login is the only one), only
    `first_visitor_admin`. The name `lan_risks` is the API's. `internal_ports_closed` is the
    move to `internal` that stops publishing host ports; the server sends its sentence in `lan_risk_messages`. */
export type LanRisk = 'no_login' | 'first_visitor_admin' | 'needs_https' | 'internal_ports_closed'

/** What carries a risk: a stack member, an app of the list, or the install preview's `exposure`. `install_exposure` is
    where a new install of it lands; on a `domain` the sentences are `domain_risk_messages`, otherwise the LAN's. */
export interface Risky {
  install_exposure?: string | null
  lan_risks?: readonly string[]
  lan_risk_messages?: Record<string, string>
  domain_risk_messages?: Record<string, string>
}

/** The warning lines of a row, one per risk, in the server's own words, so the dialog says what the API will
    require: the LAN sentences (`lan_risk_messages`), or the domain ones (`domain_risk_messages`) for an app that
    installs on a domain. A risk the server sent no sentence for is named by its code rather than left out. */
export function riskLines(r: Risky): { code: string; text: string }[] {
  const said = r.install_exposure === 'domain' ? r.domain_risk_messages : r.lan_risk_messages
  return (r.lan_risks ?? []).map((code) => ({ code, text: said?.[code] ?? `Risk: ${code.replaceAll('_', ' ')}` }))
}

/** The sentence under a list of warnings that makes the click on Install the operator's acknowledgement of them.
    Empty when no ticked app carries a warning. */
export function acceptNote(names: readonly string[], lines: number = names.length): string {
  return names.length === 0 ? '' : `Installing ${names.join(', ')} accepts the ${lines === 1 ? 'warning' : 'warnings'} above.`
}

/** How a new install stands with its login: an app with its own login keeps it, and StackHull's sign-in stands in
    only until StackHull confirms that login works. `mode` is the mode a new install renders (`InstallPreview.auth.mode`, a
    stack member's `install_auth_mode`); `login_policy` marks the app that starts behind StackHull's sign-in, `creates_admin`
    says StackHull makes its first admin (its `admin_password` secret), and `installed` keeps an app that stayed behind the
    sign-in from reading as "securing". */
export interface LoginFacts {
  own_login?: boolean
  mode?: unknown
  login_policy?: boolean
  creates_admin?: boolean
  installed?: boolean
}

/** The sentence a row or the install summary says about an app's login. */
export function loginNote(f: LoginFacts): string {
  const mode = typeof f.mode === 'string' ? f.mode : ''
  // the note is about the app's own login: an app without one keeps the StackHull sign-in (or has no route at all), which
  // the placement label already says
  if (f.own_login !== true) return ''
  if (f.login_policy === true && f.installed !== true && mode !== 'app') {
    return 'Securing… then switches to its own login'
  }
  if (mode === 'app') return f.creates_admin === true ? 'Uses its own login (StackHull creates the admin)' : 'Uses its own login'
  return 'Behind StackHull sign-in'
}

/** The small muted label of an exposure: Domain, LAN or Internal. Empty when the exposure is unknown or absent. */
export function whereLabel(exposure: string | null | undefined): string {
  switch (exposure) {
    case 'domain': return 'Domain'
    case 'lan': return 'LAN'
    case 'internal': return 'Internal'
    default: return ''
  }
}
