/* "Install stack" (WP-255): what starts ticked, what is locked, the desk servers as one radio set, and the three
   answers to Confirm (202 starts, 409 follows, 422 says why). WP-262 adds where each app will live, "Needs a domain"
   and the no-login warning; WP-261c the warning per LAN risk and the `acknowledge` the install sends after it. */
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sent, stubFetch } from '../test/helpers'
import { Where } from '../test/render'
import { desk, domainRiskText, member, needsDomain, openOnDomain, openOnLan, riskText, stack } from '../test/stacks'
import { StackInstallDialog } from './StackInstallDialog'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => vi.unstubAllGlobals())

const MANAGE = stack('manage', 'Management', 9, [
  member('heimdall', { name: 'Heimdall', core: true }), member('homarr', { name: 'Homarr' }), member('dozzle', { name: 'Dozzle' }),
])
const REMOTE = (installed: string | null = null) => stack('remote', 'Remote access', 7, [
  member('betterdesk', { name: 'BetterDesk', switch: desk(installed), installed: installed === 'betterdesk', state: installed === 'betterdesk' ? 'running' : 'absent' }),
  member('rustdesk', { name: 'RustDesk', switch: desk(installed), installed: installed === 'rustdesk', state: installed === 'rustdesk' ? 'running' : 'absent' }),
  member('guacamole', { name: 'Guacamole' }),
])

function show(s = MANAGE) {
  const onStarted = vi.fn()
  const onClose = vi.fn()
  const onConflict = vi.fn()
  render(
    <MemoryRouter initialEntries={['/store']}>
      <StackInstallDialog stack={s} onClose={onClose} onStarted={onStarted} onConflict={onConflict} />
      <Where />
    </MemoryRouter>,
  )
  return { onStarted, onClose, onConflict }
}
const confirm = (n: number) => screen.getByRole('button', { name: `Install ${n} ${n === 1 ? 'app' : 'apps'}` })

test('it is titled with the stack, shows the blurb, and the core apps start ticked', () => {
  show()
  const d = screen.getByRole('dialog', { name: 'Install Management' })
  expect(within(d).getByRole('heading', { name: 'Install Management' })).toBeInTheDocument()
  expect(within(d).getByText('Management blurb.')).toBeInTheDocument()
  expect(screen.getByLabelText('Heimdall')).toBeChecked()
  expect(screen.getByLabelText('Homarr')).not.toBeChecked()
  expect(screen.getByLabelText('Dozzle')).not.toBeChecked()
  expect(confirm(1)).toBeEnabled()
})

test('the count on Confirm follows the ticks, and with none ticked it is off', async () => {
  show()
  await userEvent.click(screen.getByLabelText('Homarr'))
  expect(confirm(2)).toBeEnabled()
  await userEvent.click(screen.getByLabelText('Heimdall'))
  await userEvent.click(screen.getByLabelText('Homarr'))
  expect(confirm(0)).toBeDisabled()
})

test('installed members are listed and locked, and are not sent', async () => {
  const f = stubFetch({ 'POST /api/stacks/manage/install': res({ job_id: 1 }, 202) })
  show(stack('manage', 'Management', 9, [
    member('heimdall', { name: 'Heimdall', core: true, installed: true, state: 'running' }),
    member('homarr', { name: 'Homarr' }),
  ]))
  const locked = screen.getByLabelText(/Heimdall/)
  expect(locked).toBeChecked()
  expect(locked).toBeDisabled()
  expect(screen.getByText('already installed')).toBeInTheDocument()
  expect(confirm(0)).toBeDisabled() // the core app is already there: nothing is ticked
  await userEvent.click(screen.getByLabelText('Homarr'))
  await userEvent.click(confirm(1))
  expect(JSON.parse(sent(f, 'POST /api/stacks/manage/install')?.body as string)).toEqual({ apps: ['homarr'] })
})

test('the desk servers are one radio set with None, never ticked first', async () => {
  show(REMOTE())
  const set = screen.getByRole('group', { name: 'Desk server (pick one)' })
  expect(within(set).getByRole('radio', { name: 'None' })).toBeChecked()
  expect(within(set).getAllByRole('radio').map((r) => (r as HTMLInputElement).checked)).toEqual([true, false, false])
  expect(confirm(0)).toBeDisabled()
  await userEvent.click(within(set).getByRole('radio', { name: 'BetterDesk' }))
  expect(confirm(1)).toBeEnabled()
  await userEvent.click(within(set).getByRole('radio', { name: 'RustDesk' }))
  expect(within(set).getByRole('radio', { name: 'BetterDesk' })).not.toBeChecked()
  expect(confirm(1)).toBeEnabled() // still one: the radio replaced the pick
  await userEvent.click(within(set).getByRole('radio', { name: 'None' }))
  expect(confirm(0)).toBeDisabled()
})

test('with one desk server installed, the other is disabled and says why, and the installed one is locked', () => {
  show(REMOTE('rustdesk'))
  const set = screen.getByRole('group', { name: 'Desk server (pick one)' })
  const held = within(set).getByRole('radio', { name: /RustDesk already installed/ })
  expect(held).toBeDisabled()
  expect(held).toBeChecked() // and None too: the locked radio is not in the set's name, so both stay checked
  expect(within(set).getByRole('radio', { name: 'None' })).toBeChecked()
  const rival = within(set).getByRole('radio', { name: /BetterDesk/ })
  expect(rival).toBeDisabled()
  expect(rival).toHaveAccessibleDescription('Only one Desk server at a time: rustdesk is installed. Switch instead.')
})

test("Confirm posts the ticked apps in the stack's order and hands over to the caller on 202", async () => {
  const f = stubFetch({ 'POST /api/stacks/manage/install': res({ job_id: 5 }, 202) })
  const { onStarted } = show()
  await userEvent.click(screen.getByLabelText('Dozzle'))
  await userEvent.click(screen.getByLabelText('Homarr'))
  await userEvent.click(confirm(3))
  const init = sent(f, 'POST /api/stacks/manage/install')
  expect(JSON.parse(init?.body as string)).toEqual({ apps: ['heimdall', 'homarr', 'dozzle'] })
  expect(init?.headers['X-CSRF-Token']).toBe('tok')
  expect(onStarted).toHaveBeenCalledOnce()
})

test('a 409 keeps the dialog open with the reason and lets the caller follow the live plan', async () => {
  stubFetch({ 'POST /api/stacks/manage/install': res({ code: 'conflict', message: 'a plan is already running' }, 409) })
  const { onStarted, onConflict } = show()
  await userEvent.click(confirm(1))
  expect(await screen.findByRole('alert')).toHaveTextContent('Another install plan is running. Its progress is shown on this page.')
  expect(onConflict).toHaveBeenCalledOnce()
  expect(onStarted).not.toHaveBeenCalled()
  expect(confirm(1)).toBeEnabled() // not stuck busy
})

test('a 422 shows the refusal and lists the kernel modules that are missing', async () => {
  stubFetch({
    'POST /api/stacks/remote/install': res({
      code: 'validation_error', message: 'kernel modules are not loaded (wg-easy: wireguard)',
      detail: { kernel_modules: [{ app: 'wg-easy', module: 'wireguard' }, { app: 'wg-easy', module: 'iptable_nat' }] },
    }, 422),
  })
  const { onStarted } = show(REMOTE())
  await userEvent.click(screen.getByLabelText('Guacamole'))
  await userEvent.click(confirm(1))
  expect(await screen.findByRole('alert')).toHaveTextContent('kernel modules are not loaded (wg-easy: wireguard)')
  const list = screen.getByRole('list', { name: 'Missing kernel modules' })
  expect(within(list).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['wg-easy: wireguard', 'wg-easy: iptable_nat'])
  expect(onStarted).not.toHaveBeenCalled()
})

test('a failed request shows a generic message, and Cancel closes without another request', async () => {
  const f = vi.fn(async () => { throw new TypeError('network down') })
  vi.stubGlobal('fetch', f)
  const { onClose } = show()
  await userEvent.click(confirm(1))
  expect(await screen.findByRole('alert')).toHaveTextContent('Request failed')
  const requests = f.mock.calls.length
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(onClose).toHaveBeenCalledOnce()
  expect(f.mock.calls).toHaveLength(requests)
})

// -- WP-262: installing with no domain -----------------------------------------------------------------------

const MAIL = stack('mail', 'Mail', 4, [
  needsDomain('stalwart', { name: 'Stalwart', core: true }),
  // prefers stalwart: skipped with it, though it can be ticked by hand
  member('snappymail', { name: 'SnappyMail', core: true, install_exposure: 'lan', skip_without_domain: true }),
  member('roundcube', { name: 'Roundcube', install_exposure: 'lan' }),
])

test('with no domain a core app that needs one starts unticked and disabled, with the reason and a link to Domain settings', async () => {
  show(MAIL)
  const stalwart = screen.getByRole('checkbox', { name: 'Stalwart' })
  expect(stalwart).toBeDisabled()
  expect(stalwart).not.toBeChecked()
  expect(stalwart).toHaveAccessibleDescription('Needs a domain')
  expect(screen.getByText('Needs a domain')).toBeInTheDocument()
  const link = screen.getByRole('link', { name: 'Set a domain for Stalwart' })
  expect(link).toHaveAttribute('href', '/settings/domain')
  expect(link).toHaveTextContent('Set a domain')
  await userEvent.click(link)
  expect(screen.getByTestId('where')).toHaveTextContent('/settings/domain')
})

test('an app that only prefers one that needs a domain starts unticked, but can be ticked by hand', async () => {
  const f = stubFetch({ 'POST /api/stacks/mail/install': res({ job_id: 3 }, 202) })
  show(MAIL)
  const snappy = screen.getByRole('checkbox', { name: 'SnappyMail' })
  expect(snappy).toBeEnabled()
  expect(snappy).not.toBeChecked()
  expect(confirm(0)).toBeDisabled() // nothing is ticked first: both core apps are left out
  await userEvent.click(snappy)
  await userEvent.click(confirm(1))
  expect(JSON.parse(sent(f, 'POST /api/stacks/mail/install')?.body as string)).toEqual({ apps: ['snappymail'] })
})

test('an app that needs a domain cannot be ticked, so it is never sent', async () => {
  const f = stubFetch({ 'POST /api/stacks/mail/install': res({ job_id: 3 }, 202) })
  show(MAIL)
  await userEvent.click(screen.getByRole('checkbox', { name: 'Stalwart' }))
  expect(screen.getByRole('checkbox', { name: 'Stalwart' })).not.toBeChecked()
  await userEvent.click(screen.getByRole('checkbox', { name: 'Roundcube' }))
  await userEvent.click(confirm(1))
  expect(JSON.parse(sent(f, 'POST /api/stacks/mail/install')?.body as string)).toEqual({ apps: ['roundcube'] })
})

test('each row says where the app will live, in a small muted label', () => {
  show(stack('mix', 'Mix', 1, [
    member('a', { name: 'Alpha', install_exposure: 'domain' }),
    member('b', { name: 'Beta', install_exposure: 'lan' }),
    member('c', { name: 'Gamma', install_exposure: 'internal' }),
    member('d', { name: 'Delta', installed: true, state: 'running' }),
  ]))
  const label = (name: string) => document.getElementById(screen.getByRole('checkbox', { name }).getAttribute('aria-describedby') ?? '')
  expect(label('Alpha')).toHaveTextContent('Domain')
  expect(label('Beta')).toHaveTextContent('LAN')
  expect(label('Gamma')).toHaveTextContent('Internal')
  expect(label('Alpha')).toHaveClass('muted')
  expect(screen.getByRole('checkbox', { name: 'Alpha' })).toHaveAccessibleDescription('Domain')
  expect(screen.getByRole('checkbox', { name: /Delta/ })).not.toHaveAttribute('aria-describedby') // already there: no where
})

test('a member that installs as a LAN port with no login carries the warning, and stays tickable', async () => {
  const f = stubFetch({ 'POST /api/stacks/manage/install': res({ job_id: 4 }, 202) })
  show(stack('manage', 'Management', 9, [
    openOnLan('heimdall', { name: 'Heimdall', core: true }),
    member('homarr', { name: 'Homarr', install_exposure: 'lan' }),
  ]))
  const notes = screen.getAllByRole('note')
  expect(notes).toHaveLength(1) // Homarr has a login of its own
  expect(notes[0]).toHaveTextContent(riskText('Heimdall').no_login)
  const heimdall = screen.getByRole('checkbox', { name: 'Heimdall' })
  expect(heimdall).toHaveAccessibleDescription(`LAN ${riskText('Heimdall').no_login}`)
  expect(heimdall).toBeChecked()
  await userEvent.click(confirm(1))
  // WP-261c: Heimdall stays pre-ticked, its warning is on screen, and the install carries the acknowledgement
  expect(JSON.parse(sent(f, 'POST /api/stacks/manage/install')?.body as string)).toEqual({ apps: ['heimdall'], acknowledge: ['heimdall'] })
})

// -- WP-261i: where the app's login leaves it -------------------------------------------------------------------

test('a row says an app keeps its own login, or that it is securing first', () => {
  show(stack('manage', 'Management', 9, [
    member('sonarr', { name: 'Sonarr', own_login: true, install_auth_mode: 'sso+bypass', login_policy: true, creates_admin: true }),
    member('radarr', { name: 'Radarr', own_login: true, install_auth_mode: 'app', creates_admin: true }),
    member('seerr', { name: 'Seerr', own_login: true, install_auth_mode: 'app' }),
    member('grafana', { name: 'Grafana', own_login: true, install_auth_mode: 'sso' }),
  ]))
  expect(screen.getByText('Securing… then switches to its own login')).toBeInTheDocument()
  expect(screen.getByText('Uses its own login (Stackhull creates the admin)')).toBeInTheDocument()
  expect(screen.getByText('Uses its own login')).toBeInTheDocument()
  expect(screen.getAllByText('Behind Stackhull sign-in')).toHaveLength(1)
  expect(screen.getByRole('checkbox', { name: 'Radarr' })).toHaveAccessibleDescription('Domain Uses its own login (Stackhull creates the admin)')
})

// -- WP-261c: the acknowledgement follows the warning -----------------------------------------------------------

const RISKY = stack('manage', 'Management', 9, [
  openOnLan('heimdall', { name: 'Heimdall', core: true }),
  member('kuma', {
    name: 'Uptime Kuma', install_exposure: 'lan', lan_risks: ['first_visitor_admin'],
    lan_risk_messages: { first_visitor_admin: riskText('Uptime Kuma').first_visitor_admin },
  }),
  member('vault', {
    name: 'Vaultwarden', install_exposure: 'lan', lan_risks: ['needs_https'],
    lan_risk_messages: { needs_https: riskText('Vaultwarden').needs_https },
  }),
  member('homarr', { name: 'Homarr', install_exposure: 'lan' }),
])

test('each risk of a LAN port is one warning line in the server words, and describes its box', () => {
  show(RISKY)
  expect(screen.getAllByRole('note')).toHaveLength(3) // Homarr has none
  expect(screen.getByRole('checkbox', { name: 'Uptime Kuma' })).toHaveAccessibleDescription(`LAN ${riskText('Uptime Kuma').first_visitor_admin}`)
  expect(screen.getByRole('checkbox', { name: 'Vaultwarden' })).toHaveAccessibleDescription(`LAN ${riskText('Vaultwarden').needs_https}`)
  expect(screen.getByRole('checkbox', { name: 'Homarr' })).toHaveAccessibleDescription('LAN')
})

test('an app with two risks has a line for each', () => {
  show(stack('manage', 'Management', 9, [
    member('both', {
      name: 'Both', install_exposure: 'lan', lan_risks: ['no_login', 'needs_https'],
      lan_risk_messages: { no_login: riskText('Both').no_login, needs_https: riskText('Both').needs_https },
    }),
  ]))
  expect(screen.getAllByRole('note').map((n) => n.textContent)).toEqual([riskText('Both').no_login, riskText('Both').needs_https])
})

test('only the ticked apps that show a warning are acknowledged, and a riskless one is not', async () => {
  const f = stubFetch({ 'POST /api/stacks/manage/install': res({ job_id: 5 }, 202) })
  show(RISKY)
  await userEvent.click(screen.getByLabelText('Homarr')) // no risk
  await userEvent.click(screen.getByLabelText('Vaultwarden'))
  await userEvent.click(confirm(3)) // Heimdall (pre-ticked), Homarr, Vaultwarden; Uptime Kuma stays unticked
  expect(JSON.parse(sent(f, 'POST /api/stacks/manage/install')?.body as string)).toEqual({
    apps: ['heimdall', 'vault', 'homarr'], // the stack's own order
    acknowledge: ['heimdall', 'vault'],
  })
})

test('the dialog says what the click accepts, naming the ticked apps that carry a warning', async () => {
  show(RISKY)
  expect(screen.getByText('Installing Heimdall accepts the warning above.')).toBeInTheDocument()
  await userEvent.click(screen.getByLabelText('Uptime Kuma'))
  expect(screen.getByText('Installing Heimdall, Uptime Kuma accepts the warnings above.')).toBeInTheDocument()
  await userEvent.click(screen.getByLabelText('Heimdall'))
  await userEvent.click(screen.getByLabelText('Uptime Kuma'))
  expect(screen.queryByText(/accepts the/)).toBeNull() // nothing risky ticked: nothing to accept
})

test('an install with no warning on screen sends no acknowledge', async () => {
  const f = stubFetch({ 'POST /api/stacks/manage/install': res({ job_id: 6 }, 202) })
  show(RISKY)
  await userEvent.click(screen.getByLabelText('Heimdall'))
  await userEvent.click(screen.getByLabelText('Homarr'))
  await userEvent.click(confirm(1))
  expect(JSON.parse(sent(f, 'POST /api/stacks/manage/install')?.body as string)).toEqual({ apps: ['homarr'] })
})

test('a 422 that wants the acknowledgement shows the server message, and a retry sends only what is on screen', async () => {
  const f = stubFetch({
    'POST /api/stacks/manage/install': res({
      code: 'validation_error', message: `Acknowledge the risk first. ${riskText('Heimdall').no_login}`,
      detail: { apps: ['heimdall'], risks: { heimdall: ['no_login'] }, messages: {} },
    }, 422),
  })
  show(RISKY)
  await userEvent.click(confirm(1))
  expect(await screen.findByRole('alert')).toHaveTextContent(`Acknowledge the risk first. ${riskText('Heimdall').no_login}`)
  await userEvent.click(confirm(1))
  expect(JSON.parse(sent(f, 'POST /api/stacks/manage/install')?.body as string)).toEqual({ apps: ['heimdall'], acknowledge: ['heimdall'] })
})

test('an app that needs a domain shows no LAN warning and is never acknowledged', () => {
  show(stack('manage', 'Management', 9, [needsDomain('vault', { name: 'Vaultwarden', lan_risks: ['needs_https'], lan_risk_messages: { needs_https: 'x' } })]))
  expect(screen.queryAllByRole('note')).toHaveLength(0)
})

test('a desk server that needs a domain is a disabled radio with the reason and the link; None and the others stay', () => {
  show(stack('remote', 'Remote access', 7, [
    member('betterdesk', { name: 'BetterDesk', switch: desk(), install_exposure: 'lan' }),
    needsDomain('cortendesk', { name: 'CortenDesk', switch: desk() }),
  ]))
  const set = screen.getByRole('group', { name: 'Desk server (pick one)' })
  const corten = within(set).getByRole('radio', { name: 'CortenDesk' })
  expect(corten).toBeDisabled()
  expect(corten).toHaveAccessibleDescription('Needs a domain')
  expect(within(set).getByRole('link', { name: 'Set a domain for CortenDesk' })).toHaveAttribute('href', '/settings/domain')
  expect(within(set).getByRole('radio', { name: 'BetterDesk' })).toBeEnabled()
  expect(within(set).getByRole('radio', { name: 'None' })).toBeChecked()
})

test('a 422 that names the apps shows the refusal as it is', async () => {
  stubFetch({
    'POST /api/stacks/mail/install': res({
      code: 'validation_error', message: 'Stalwart needs a domain: set one in Settings → Domain first', detail: { apps: ['stalwart'] },
    }, 422),
  })
  show(MAIL)
  await userEvent.click(screen.getByRole('checkbox', { name: 'Roundcube' }))
  await userEvent.click(confirm(1))
  expect(await screen.findByRole('alert')).toHaveTextContent('Stalwart needs a domain: set one in Settings → Domain first')
})

// -- WP-261g: a domain with no sign-in in front of the app is a risk too -------------------------------------------

const OPEN_DOMAIN = stack('media', 'Media', 2, [
  member('plex', { name: 'Plex', core: true }),
  openOnDomain('seerr', { name: 'Seerr' }),
  member('kuma', { name: 'Uptime Kuma', domain_risk_messages: { first_visitor_admin: domainRiskText('Uptime Kuma') } }), // behind SSO
])

test('an app on a domain with no sign-in in front says the internet and to finish setup, in a note on its row', () => {
  show(OPEN_DOMAIN)
  const seerr = screen.getByRole('checkbox', { name: 'Seerr' })
  expect(seerr).toHaveAccessibleDescription(`Domain ${domainRiskText('Seerr')}`)
  expect(screen.getByRole('note')).toHaveTextContent('Anyone on the internet who opens Seerr before you finish its setup becomes its admin. Finish setup right after install.')
  expect(screen.queryByText(riskText('Seerr').first_visitor_admin)).toBeNull() // not the LAN sentence
  expect(screen.getByRole('checkbox', { name: 'Uptime Kuma' })).toHaveAccessibleDescription('Domain') // SSO: no warning
})

test('a ticked domain-risk app is acknowledged, an unticked one is not, and the dialog says what the click accepts', async () => {
  const f = stubFetch({ 'POST /api/stacks/media/install': res({ job_id: 15 }, 202) })
  show(OPEN_DOMAIN)
  expect(screen.queryByText(/accepts the/)).toBeNull() // Plex (ticked) has no warning, Seerr is not ticked yet
  await userEvent.click(screen.getByLabelText('Seerr'))
  expect(screen.getByText('Installing Seerr accepts the warning above.')).toBeInTheDocument()
  await userEvent.click(confirm(2))
  expect(JSON.parse(sent(f, 'POST /api/stacks/media/install')?.body as string)).toEqual({ apps: ['plex', 'seerr'], acknowledge: ['seerr'] })
})

test('the plan without the domain-risk app sends no acknowledge', async () => {
  const f = stubFetch({ 'POST /api/stacks/media/install': res({ job_id: 16 }, 202) })
  show(OPEN_DOMAIN)
  await userEvent.click(confirm(1))
  expect(JSON.parse(sent(f, 'POST /api/stacks/media/install')?.body as string)).toEqual({ apps: ['plex'] })
})

test('a member with a manifest install note shows it in its row, and one without shows none', () => {
  show(stack('files', 'Files', 3, [
    member('immich', { name: 'Immich', install_note: 'Immich needs about 2 GB of RAM.' }),
    member('sftpgo', { name: 'Sftpgo' }),
  ]))
  const withNote = screen.getByLabelText('Immich').closest('.app-row') as HTMLElement
  expect(within(withNote).getByRole('note')).toHaveTextContent('Immich needs about 2 GB of RAM.')
  const without = screen.getByLabelText('Sftpgo').closest('.app-row') as HTMLElement
  expect(within(without).queryByRole('note')).toBeNull()
})

/* WP-2: the dialog asks the install preview what the batch would clash over and names each clash with its app. */
test('a clash on a member is named with its app and what the install will do', async () => {
  stubFetch({
    'POST /api/stacks/manage/install/preview': res({ stack: 'manage', members: [
      { app: 'homarr', port_conflicts: [
        { container: 'main', container_port: 80, proto: 'tcp', host_port: 8080, family: 'v4', host_ip: '0.0.0.0',
          kind: 'app', holder: 'qbittorrent', message: '8080/tcp is already assigned to qbittorrent',
          resolution: 'moved', move_to: 8081, next_free: null },
      ] },
    ] }),
  })
  show()
  const list = await screen.findByRole('list', { name: 'Port clashes' })
  const line = within(list).getByText('Homarr: 8080/tcp is already assigned to qbittorrent; the install will move it to 8081.')
  expect(line).toHaveAttribute('data-tone', 'note')
  expect(within(screen.getByRole('dialog')).getByRole('heading', { name: 'Ports' })).toBeInTheDocument()
})

test('a preview that cannot be read shows no ports section, and the install still works', async () => {
  const f = stubFetch({ 'POST /api/stacks/manage/install': res({ job_id: 9 }, 202) })
  show()
  await waitFor(() => expect(screen.queryByRole('list', { name: 'Port clashes' })).toBeNull())
  await userEvent.click(confirm(1))
  await waitFor(() => expect(sent(f, 'POST /api/stacks/manage/install')).toBeDefined())
})
