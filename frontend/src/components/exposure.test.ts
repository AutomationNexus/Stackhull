/* The words the install dialogs share for a risky placement and for an app's login. */
import { expect, test } from 'vitest'
import { acceptNote, loginNote, riskLines, type LanRisk } from './exposure'

const risk = {
  lan_risks: ['first_visitor_admin'],
  lan_risk_messages: { first_visitor_admin: 'LAN words.' },
  domain_risk_messages: { first_visitor_admin: 'Domain words.' },
}

test('an app that installs on a domain says its risk in the domain words, any other in the LAN words', () => {
  expect(riskLines({ ...risk, install_exposure: 'domain' })).toEqual([{ code: 'first_visitor_admin', text: 'Domain words.' }])
  expect(riskLines({ ...risk, install_exposure: 'lan' })).toEqual([{ code: 'first_visitor_admin', text: 'LAN words.' }])
  expect(riskLines(risk)).toEqual([{ code: 'first_visitor_admin', text: 'LAN words.' }]) // a preview from before the field
})

test('a risk the server sent no sentence for is named by its code, and no risk is no line', () => {
  expect(riskLines({ install_exposure: 'domain', lan_risks: ['first_visitor_admin'] })).toEqual([
    { code: 'first_visitor_admin', text: 'Risk: first visitor admin' }])
  expect(riskLines({ install_exposure: 'domain', domain_risk_messages: { first_visitor_admin: 'x' } })).toEqual([])
})

// The new internal_ports_closed code flows through the same one-sentence line the install dialog,
// the stack checklist and the Address panel share. The server's sentence wins; the code is named only when it is missing.
test('internal_ports_closed is a LAN risk: the server sentence, the code only when it is missing', () => {
  const code: LanRisk = 'internal_ports_closed' // the union carries it, so `riskLines` accepts it everywhere
  expect(riskLines({ lan_risks: [code], lan_risk_messages: {
    internal_ports_closed: 'Sonarr would stop publishing host ports 8989/tcp on internal, where it is reachable only inside its stack.',
  } })).toEqual([{ code, text: 'Sonarr would stop publishing host ports 8989/tcp on internal, where it is reachable only inside its stack.' }])
  expect(riskLines({ lan_risks: [code] })).toEqual([{ code, text: 'Risk: internal ports closed' }])
  // the three existing codes are unchanged
  expect(riskLines({
    lan_risks: ['no_login', 'first_visitor_admin', 'needs_https'],
    lan_risk_messages: { no_login: 'a', first_visitor_admin: 'b', needs_https: 'c' },
  })).toEqual([{ code: 'no_login', text: 'a' }, { code: 'first_visitor_admin', text: 'b' }, { code: 'needs_https', text: 'c' }])
})

test('where an app login leaves it: own login, the StackHull sign-in, or the transitional first install', () => {
  // an app with its own login keeps it, and StackHull makes the first admin
  expect(loginNote({ own_login: true, mode: 'app', creates_admin: true })).toBe('Uses its own login (StackHull creates the admin)')
  // one StackHull cannot set up (Better-ccflare's first key is the operator's) claims no admin
  expect(loginNote({ own_login: true, mode: 'app' })).toBe('Uses its own login')
  // a login-policy app's first install renders the StackHull sign-in, then moves to its own login
  expect(loginNote({ own_login: true, mode: 'sso', login_policy: true, creates_admin: true }))
    .toBe('Securing… then switches to its own login')
  // an installed app that stayed behind the sign-in is not "securing" any more
  expect(loginNote({ own_login: true, mode: 'sso', login_policy: true, installed: true })).toBe('Behind StackHull sign-in')
  // its own login is only a choice, not in use: StackHull's sign-in is what stands in front
  expect(loginNote({ own_login: true, mode: 'sso' })).toBe('Behind StackHull sign-in')
  // an app with no own login says nothing here: its placement label already says what stands in front
  expect(loginNote({ own_login: false, mode: 'sso' })).toBe('')
  // a payload from before the field says nothing rather than guessing
  expect(loginNote({ mode: 'sso' })).toBe('')
})

test('what the click accepts is said without naming a placement', () => {
  expect(acceptNote(['Seerr'])).toBe('Installing Seerr accepts the warning above.')
  expect(acceptNote(['Seerr', 'Plex'])).toBe('Installing Seerr, Plex accepts the warnings above.')
  expect(acceptNote(['Seerr'], 2)).toBe('Installing Seerr accepts the warnings above.')
  expect(acceptNote([])).toBe('')
})
