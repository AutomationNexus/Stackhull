/* The wizard's Apps step by stack: legends, the core apps ticked on the first visit, the desk radios.
   with no domain, the apps that need one are disabled with the reason and a way to the Domain step, each row
   says where it will live, and a LAN port with no login carries a warning. Every LAN risk is a warning
   line, and Continue keeps the ticked warned apps as `acknowledge` for the install. */
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../../test/helpers'
import { desk, domainRiskText, member, needsDomain, openOnDomain, openOnLan, riskText, stack } from '../../../test/stacks'
import { stepProps } from '../../../test/stepProps'
import { AppsStep } from './AppsStep'

afterEach(() => vi.unstubAllGlobals())

const app = (id: string, group: string) => ({ id, name: id, group, installed: false, state: 'absent' })
const APPS = res({ apps: [
  app('heimdall', 'manage'), app('homarr', 'manage'), app('plex', 'media'), app('traefik', 'builtin'),
  app('betterdesk', 'remote'), app('rustdesk', 'remote'),
] })
const STACKS = res({ stacks: [
  stack('media', 'Media servers', 2, [member('plex', { core: true })]),
  stack('remote', 'Remote access', 7, [
    member('betterdesk', { switch: desk() }), member('rustdesk', { switch: desk() }),
  ]),
  stack('manage', 'Management', 9, [member('heimdall', { core: true }), member('homarr')]),
] })
const serve = () => stubFetch({ 'GET /api/apps?installed=false': APPS, 'GET /api/stacks': STACKS })

test('the legends are the stack titles in stack order and the core apps start ticked', async () => {
  serve()
  render(<AppsStep {...stepProps()} />)
  const media = await screen.findByRole('group', { name: 'Media servers' })
  const legends = screen.getAllByRole('group').map((g) => g.querySelector('legend')?.textContent)
  expect(legends).toEqual(['Media servers', 'Remote access: Desk server (pick one)', 'Management'])
  expect(within(media).getByLabelText('plex')).toBeChecked()
  const manage = screen.getByRole('group', { name: 'Management' })
  expect(within(manage).getByLabelText('heimdall')).toBeChecked()
  expect(within(manage).getByLabelText('homarr')).not.toBeChecked()
})

test('the desk servers are a radio set with None selected', async () => {
  serve()
  const p = stepProps()
  render(<AppsStep {...p} />)
  const remote = await screen.findByRole('group', { name: 'Remote access: Desk server (pick one)' })
  expect(within(remote).getByRole('radio', { name: 'None' })).toBeChecked()
  await userEvent.click(within(remote).getByRole('radio', { name: 'rustdesk' }))
  expect(within(remote).getByRole('radio', { name: 'betterdesk' })).not.toBeChecked()
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps.sort()).toEqual(['heimdall', 'plex', 'rustdesk'])
})

test('unticking a core app is kept; the picks are not reset on the way back', async () => {
  serve()
  const p = stepProps()
  const first = render(<AppsStep {...p} />)
  await userEvent.click(await screen.findByLabelText('plex'))
  await userEvent.click(screen.getByLabelText('heimdall'))
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps).toEqual([])
  expect(p.shared.appsChosen).toBe(true)
  first.unmount()
  render(<AppsStep {...p} />) // the wizard returns to the step: the empty choice is the operator's
  await screen.findByRole('group', { name: 'Media servers' })
  expect(screen.getByLabelText('plex')).not.toBeChecked()
  expect(screen.getByLabelText('heimdall')).not.toBeChecked()
})

test('an earlier selection is not replaced by the core apps', async () => {
  serve()
  const p = stepProps()
  p.shared.apps = ['homarr']
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Management' })
  expect(screen.getByLabelText('homarr')).toBeChecked()
  expect(screen.getByLabelText('heimdall')).not.toBeChecked()
})

test('when /api/stacks fails the legend is the group id and nothing is ticked', async () => {
  stubFetch({ 'GET /api/apps?installed=false': APPS })
  render(<AppsStep {...stepProps()} />)
  const manage = await screen.findByRole('group', { name: 'manage' })
  expect(within(manage).getByLabelText('heimdall')).not.toBeChecked()
  expect(screen.queryByRole('group', { name: 'builtin' })).toBeNull()
  expect(screen.getAllByRole('checkbox').filter((c) => (c as HTMLInputElement).checked)).toHaveLength(0)
})

// -- "No domain for now" -----------------------------------------------------------------------------

const lacking = (id: string, group: string) => ({ ...app(id, group), install_exposure: null, needs_domain: true })
const onLan = (id: string, group: string) => ({ ...app(id, group), install_exposure: 'lan', needs_domain: false })
const NO_DOMAIN_APPS = res({ apps: [
  lacking('stalwart', 'mail'), onLan('snappymail', 'mail'), onLan('roundcube', 'mail'),
  lacking('vaultwarden', 'security'), onLan('heimdall', 'manage'), onLan('homarr', 'manage'),
] })
const NO_DOMAIN_STACKS = res({ stacks: [
  stack('mail', 'Mail', 4, [
    needsDomain('stalwart', { core: true }),
    member('snappymail', { core: true, install_exposure: 'lan', skip_without_domain: true }),
    member('roundcube', { core: true, install_exposure: 'lan' }),
  ]),
  stack('security', 'Security', 8, [needsDomain('vaultwarden', { core: true })]),
  stack('manage', 'Management', 9, [openOnLan('heimdall', { core: true }), member('homarr', { install_exposure: 'lan' })]),
] })
const serveNoDomain = () => stubFetch({ 'GET /api/apps?installed=false': NO_DOMAIN_APPS, 'GET /api/stacks': NO_DOMAIN_STACKS })

test('with no domain the apps that need one start unticked and disabled, with the reason', async () => {
  serveNoDomain()
  render(<AppsStep {...stepProps()} />)
  await screen.findByRole('group', { name: 'Mail' })
  for (const id of ['stalwart', 'vaultwarden']) {
    const box = screen.getByRole('checkbox', { name: id })
    expect(box).toBeDisabled()
    expect(box).not.toBeChecked()
    expect(box).toHaveAccessibleDescription('Needs a domain')
  }
  // an app that only prefers one that needs a domain is not ticked first either, but it can be ticked by hand
  expect(screen.getByRole('checkbox', { name: 'snappymail' })).toBeEnabled()
  expect(screen.getByRole('checkbox', { name: 'snappymail' })).not.toBeChecked()
  expect(screen.getByRole('checkbox', { name: 'roundcube' })).toBeChecked()
  expect(screen.getByRole('checkbox', { name: 'heimdall' })).toBeChecked()
})

test('Continue sends what is ticked and never an app that needs a domain', async () => {
  serveNoDomain()
  const p = stepProps()
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  await userEvent.click(screen.getByRole('checkbox', { name: 'homarr' }))
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps.sort()).toEqual(['heimdall', 'homarr', 'roundcube'])
  expect(p.shared.appsChosen).toBe(true)
})

test('a pick left from before the domain was dropped is not shown ticked and is not sent', async () => {
  serveNoDomain()
  const p = stepProps()
  p.shared.apps = ['stalwart', 'heimdall']
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  expect(screen.getByRole('checkbox', { name: 'stalwart' })).not.toBeChecked()
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps).toEqual(['heimdall'])
})

test('each row says where the app will live, and a LAN port with no login carries the warning', async () => {
  serveNoDomain()
  render(<AppsStep {...stepProps()} />)
  const manage = await screen.findByRole('group', { name: 'Management' })
  expect(within(manage).getByRole('checkbox', { name: 'homarr' })).toHaveAccessibleDescription('LAN')
  expect(within(manage).getByRole('checkbox', { name: 'heimdall' })).toHaveAccessibleDescription(`LAN ${riskText('heimdall').no_login}`)
  const notes = within(manage).getAllByRole('note')
  expect(notes).toHaveLength(1) // Homarr has a login of its own
  expect(notes[0]).toHaveTextContent(riskText('heimdall').no_login)
  expect(within(screen.getByRole('group', { name: 'Mail' })).queryByRole('note')).toBeNull()
})

test('with a domain the rows say Domain and nothing is disabled', async () => {
  serve()
  render(<AppsStep {...stepProps()} />)
  const manage = await screen.findByRole('group', { name: 'Management' })
  expect(within(manage).getByRole('checkbox', { name: 'heimdall' })).toHaveAccessibleDescription('Domain')
  expect(screen.getAllByRole('checkbox').filter((c) => (c as HTMLInputElement).disabled)).toHaveLength(0)
  expect(screen.queryByRole('note')).toBeNull()
  expect(screen.queryByText('Needs a domain')).toBeNull()
})

test("the link beside \"Needs a domain\" goes to the wizard's Domain step", async () => {
  serveNoDomain()
  const goToStep = vi.fn()
  const p = stepProps({ goToStep })
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  await userEvent.click(screen.getByRole('button', { name: 'Set a domain for vaultwarden' }))
  expect(goToStep).toHaveBeenCalledExactlyOnceWith('domain-certs')
  expect(p.onBack).not.toHaveBeenCalled()
})

test('without a way to a named step, the link goes one step back', async () => {
  serveNoDomain()
  const p = stepProps()
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  await userEvent.click(screen.getByRole('button', { name: 'Set a domain for stalwart' }))
  expect(p.onBack).toHaveBeenCalledOnce()
})

test('when /api/stacks fails an app the list says needs a domain is still disabled, with the reason and the link', async () => {
  stubFetch({ 'GET /api/apps?installed=false': NO_DOMAIN_APPS })
  const goToStep = vi.fn()
  render(<AppsStep {...stepProps({ goToStep })} />)
  const mail = await screen.findByRole('group', { name: 'mail' })
  const box = within(mail).getByRole('checkbox', { name: 'stalwart' })
  expect(box).toBeDisabled()
  expect(box).not.toBeChecked()
  expect(box).toHaveAccessibleDescription('Needs a domain')
  expect(within(mail).getByRole('checkbox', { name: 'roundcube' })).toBeEnabled()
  await userEvent.click(within(mail).getByRole('button', { name: 'Set a domain for stalwart' }))
  expect(goToStep).toHaveBeenCalledWith('domain-certs')
})

// -- the acknowledgement the install sends ----------------------------------------------------------

test('Continue keeps the ticked apps whose warning is on screen as acknowledge, and the install sends them', async () => {
  serveNoDomain()
  const p = stepProps()
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  expect(screen.getByText('Installing heimdall accepts the warning above.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('checkbox', { name: 'homarr' })) // a login of its own: no warning
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps.sort()).toEqual(['heimdall', 'homarr', 'roundcube'])
  expect(p.shared.acknowledge).toEqual(['heimdall'])
})

test('an unticked warned app is not acknowledged, and with none ticked there is no note', async () => {
  serveNoDomain()
  const p = stepProps()
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  await userEvent.click(screen.getByRole('checkbox', { name: 'heimdall' }))
  expect(screen.queryByText(/accepts the/)).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.acknowledge).toEqual([])
})

test('an app outside every stack carries its own warning lines and is acknowledged when ticked', async () => {
  const first = { ...app('wizarr', 'extras'), install_exposure: 'lan', needs_domain: false, lan_risks: ['first_visitor_admin'],
    lan_risk_messages: { first_visitor_admin: riskText('wizarr').first_visitor_admin } }
  stubFetch({ 'GET /api/apps?installed=false': res({ apps: [first, onLan('plain', 'extras')] }), 'GET /api/stacks': res({ stacks: [] }) })
  const p = stepProps()
  render(<AppsStep {...p} />)
  const box = await screen.findByRole('checkbox', { name: 'wizarr' })
  expect(box).toHaveAccessibleDescription(riskText('wizarr').first_visitor_admin)
  expect(screen.getAllByRole('note')).toHaveLength(1)
  await userEvent.click(box)
  await userEvent.click(screen.getByRole('checkbox', { name: 'plain' }))
  expect(screen.getByText('Installing wizarr accepts the warning above.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps.sort()).toEqual(['plain', 'wizarr'])
  expect(p.shared.acknowledge).toEqual(['wizarr'])
})

test('a pick of an app that needs a domain is never acknowledged', async () => {
  serveNoDomain()
  const p = stepProps()
  p.shared.apps = ['stalwart']
  render(<AppsStep {...p} />)
  await screen.findByRole('group', { name: 'Mail' })
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.acknowledge).toEqual([])
})

// -- a domain with no sign-in in front of the app is a risk too -------------------------------------------

test('a first-visitor app on a domain shows the domain sentence as a stack member and as a plain app, and is acknowledged', async () => {
  const wizarr = { ...app('wizarr', 'extras'), install_exposure: 'domain', needs_domain: false, lan_risks: ['first_visitor_admin'],
    lan_risk_messages: { first_visitor_admin: riskText('wizarr').first_visitor_admin },
    domain_risk_messages: { first_visitor_admin: domainRiskText('wizarr') } }
  stubFetch({
    'GET /api/apps?installed=false': res({ apps: [app('plex', 'media'), app('seerr', 'media'), wizarr] }),
    'GET /api/stacks': res({ stacks: [stack('media', 'Media servers', 2, [member('plex', { core: true }), openOnDomain('seerr')])] }),
  })
  const p = stepProps()
  render(<AppsStep {...p} />)
  const seerr = await screen.findByRole('checkbox', { name: 'seerr' })
  expect(seerr).toHaveAccessibleDescription(`Domain ${domainRiskText('seerr')}`)
  expect(screen.getByRole('checkbox', { name: 'wizarr' })).toHaveAccessibleDescription(domainRiskText('wizarr'))
  expect(screen.getAllByRole('note').map((n) => n.textContent)).toEqual([domainRiskText('seerr'), domainRiskText('wizarr')])
  expect(screen.queryByText(riskText('wizarr').first_visitor_admin)).toBeNull() // never the LAN sentence on a domain
  await userEvent.click(seerr)
  await userEvent.click(screen.getByRole('checkbox', { name: 'wizarr' }))
  expect(screen.getByText('Installing seerr, wizarr accepts the warnings above.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
  expect(p.shared.apps.sort()).toEqual(['plex', 'seerr', 'wizarr'])
  expect(p.shared.acknowledge.sort()).toEqual(['seerr', 'wizarr']) // plex is ticked too but shows no warning
})
