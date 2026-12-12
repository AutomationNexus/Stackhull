/* What a stack's checklist ticks first, with and without a domain. */
import { expect, test } from 'vitest'
import { desk, member, needsDomain, openOnLan, stack } from '../test/stacks'
import { corePicks, needDomain } from './stackPicks'

const MAIL = stack('mail', 'Mail', 4, [
  needsDomain('stalwart', { core: true }),
  // prefers stalwart: skipped with it, though it can be ticked by hand
  member('snappymail', { core: true, install_exposure: 'lan', skip_without_domain: true }),
])

test('with a domain every core app that is not installed is picked', () => {
  const s = stack('manage', 'Management', 9, [member('heimdall', { core: true }), member('homarr'), member('dozzle', { core: true })])
  expect(corePicks(s)).toEqual(['heimdall', 'dozzle'])
})

test('with no domain a core app that needs one is left out, and so is one that only prefers such an app', () => {
  expect(corePicks(MAIL)).toEqual([])
  const s = stack('mail', 'Mail', 4, [...MAIL.members, member('roundcube', { core: true, install_exposure: 'lan' })])
  expect(corePicks(s)).toEqual(['roundcube'])
})

test('a core app that installs as a LAN port with no login is still picked: it is a warning, not a refusal', () => {
  const s = stack('manage', 'Management', 9, [openOnLan('heimdall', { core: true })])
  expect(corePicks(s)).toEqual(['heimdall'])
})

test('an installed core app and a rival-held one are not picked, as before', () => {
  const s = stack('remote', 'Remote', 7, [
    member('betterdesk', { core: true, switch: desk('rustdesk') }),
    member('rustdesk', { installed: true, state: 'running', switch: desk('rustdesk') }),
    member('guacamole', { core: true, installed: true, state: 'running' }),
  ])
  expect(corePicks(s)).toEqual([])
})

test('needDomain lists the not-installed members that need a domain, across the stacks', () => {
  const security = stack('security', 'Security', 8, [needsDomain('vaultwarden', { core: true })])
  const installed = stack('x', 'X', 1, [needsDomain('already', { installed: true, state: 'running' }), member('plain')])
  expect([...needDomain([MAIL, security, installed])].sort()).toEqual(['stalwart', 'vaultwarden'])
  expect(needDomain([]).size).toBe(0)
})
