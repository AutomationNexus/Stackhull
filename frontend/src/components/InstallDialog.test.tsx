import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sent, stubFetch } from '../test/helpers'
import { Where } from '../test/render'
import { InstallDialog } from './InstallDialog'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => vi.unstubAllGlobals())

const preview = {
  app: 'plex', installed: false, missing_requires: ['traefik'], order: ['traefik', 'plex'],
  requires: [{ app: 'traefik', installed: false }],
  will_connect_to: [{ consumer: 'plex', provider: 'tautulli', capability: 'stats', direction: 'consumes', mode: 'manual' }],
  storage: { config_path: '/opt/cs/plex', data_root: '/data', hardlink: { status: 'ok', summary: 'same device' } },
  exposure: { mode: 'lan', allowed: ['lan'], url: 'http://host:32400' },
  auth: { mode: 'app', allowed: ['app'], bypass_paths: ['/hook'] },
  one_shot: ['claim'], one_shot_labels: { claim: 'Plex claim token' }, capabilities: [], route_takeovers: [] as string[],
  port_conflicts: [] as Record<string, unknown>[],
}
const show = (over = {}) => {
  const onStarted = vi.fn()
  const onClose = vi.fn()
  render(<InstallDialog preview={{ ...preview, ...over }} name="Plex" hasIcon onClose={onClose} onStarted={onStarted} />)
  return { onStarted, onClose }
}

test('renders the five sections from the preview', () => {
  show()
  for (const h of ['Requires', 'Will connect to', 'Storage', 'Ports', 'Exposure', 'Auth']) {
    expect(screen.getByRole('heading', { name: h })).toBeInTheDocument()
  }
  expect(screen.getByText('No host port clashes.')).toBeInTheDocument()
  expect(screen.getByText('traefik: will be installed')).toBeInTheDocument()
  expect(screen.getByText('plex uses tautulli for stats (manual step)')).toBeInTheDocument()
  expect(screen.getByText('/opt/cs/plex')).toBeInTheDocument()
  expect(screen.getByText('same device', { exact: false })).toBeInTheDocument()
  expect(screen.getByText('lan at http://host:32400')).toBeInTheDocument()
  expect(screen.getByText('Without Stackhull login: /hook')).toBeInTheDocument()
  expect(screen.getByRole('dialog', { name: 'Install summary' }).querySelector('img')).toHaveAttribute(
    'src', '/api/apps/plex/icon')
})

test('a manifest install note is shown as an advisory line', () => {
  show({ install_note: 'Immich needs about 2 GB of RAM.' })
  expect(screen.getByRole('note')).toHaveTextContent('Immich needs about 2 GB of RAM.')
})

test('the ports section names each clash and what the install does about it', () => {
  const base = { container: 'main', container_port: 8080, proto: 'tcp', family: 'v4', host_ip: '0.0.0.0' }
  show({
    port_conflicts: [
      { ...base, host_port: 8080, kind: 'app', holder: 'qbittorrent',
        message: '8080/tcp is already assigned to qbittorrent', resolution: 'moved', move_to: 8081, next_free: null },
      { ...base, container_port: 9000, host_port: 9000, kind: 'container', holder: 'some-proxy',
        message: '9000/tcp is published by the container some-proxy', resolution: 'blocked', move_to: null, next_free: 9001 },
    ],
  })
  const list = screen.getByRole('list', { name: 'Port clashes' })
  expect(list).toHaveTextContent('8080/tcp is already assigned to qbittorrent; the install will move it to 8081.')
  expect(list).toHaveTextContent(
    '9000/tcp is published by the container some-proxy; the next free port is 9001. The install stops there until it is free.')
  expect(list.querySelectorAll('li')[0]).toHaveAttribute('data-tone', 'note')
  expect(list.querySelectorAll('li')[1]).toHaveAttribute('data-tone', 'warn')
})

test('an app with no install note shows no note', () => {
  show()
  expect(screen.queryByRole('note')).toBeNull()
})

test('Confirm queues app.install with the requires flag and a one-shot secret, then forgets it', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 7 }, 202) })
  const { onStarted } = show()
  const claim = screen.getByLabelText('Plex claim token') as HTMLInputElement
  expect(claim).toHaveAttribute('type', 'password')
  await userEvent.type(claim, 'claim-fake-1')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(onStarted).toHaveBeenCalledWith(7)
  const init = sent(f, 'POST /api/apps/plex/install')
  expect(JSON.parse(init?.body as string)).toEqual({ with_requires: true, secrets: { claim: 'claim-fake-1' } })
  expect(claim.value).toBe('')
})

test('sends no secrets when the one-shot input is empty', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 7 }, 202) })
  show({ missing_requires: [] })
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false })
})

test('a refused install shows the message and stays open; Cancel closes', async () => {
  stubFetch({ 'POST /api/apps/plex/install': res({ code: 'conflict', message: 'plex is installed' }, 409) })
  const { onStarted, onClose } = show()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('plex is installed')
  expect(onStarted).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(onClose).toHaveBeenCalled()
})

const choice = {
  capabilities: ['gpu'],
  exposure: { mode: 'lan', allowed: ['lan', 'domain'], url: 'http://host:32400' },
  auth: { mode: 'sso', allowed: ['sso', 'app'], bypass_paths: [] },
}
const gpuOptions = res({
  app: 'plex', options: {},
  gpu_modes: { none: { available: true, hint: null }, dri: { available: true, hint: null }, nvidia: { available: false, hint: 'No NVIDIA runtime' } },
})

test('Advanced sends the chosen exposure, login and gpu mode with the install', async () => {
  const f = stubFetch({ 'GET /api/apps/plex/options': gpuOptions, 'POST /api/apps/plex/install': res({ job_id: 8 }, 202) })
  show({ ...choice, missing_requires: [] })
  await userEvent.click(screen.getByText('Advanced'))
  expect(await screen.findByText('nvidia: No NVIDIA runtime')).toBeInTheDocument()
  expect(screen.getByText(/not checked until it is running/)).toBeInTheDocument()
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'domain')
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off Stackhull login' }))
  await userEvent.selectOptions(screen.getByLabelText('GPU'), 'dri')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({
    with_requires: false, exposure: 'domain', auth_mode: 'app', options: { gpu: 'dri' },
  })
})

test('a 422 on the install names the field', async () => {
  stubFetch({
    'GET /api/apps/plex/options': gpuOptions,
    'POST /api/apps/plex/install': res({
      code: 'validation_error', message: 'invalid install',
      detail: { errors: [{ loc: ['exposure'], msg: 'domain needs a domain', type: 'value_error' }] },
    }, 422),
  })
  show({ ...choice, missing_requires: [] })
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('exposure: domain needs a domain')
})

test('a re-install starts from the stored gpu and vpn and can turn them off', async () => {
  const f = stubFetch({
    'GET /api/apps/plex/options': res({
      app: 'plex', options: { gpu: 'dri', vpn: { enabled: true, provider: 'mullvad', type: 'wireguard' } },
      gpu_modes: { none: { available: true, hint: null }, dri: { available: true, hint: null }, nvidia: { available: true, hint: null } },
    }),
    'POST /api/apps/plex/install': res({ job_id: 9 }, 202),
  })
  show({ ...choice, capabilities: ['gpu', 'vpn'], missing_requires: [] })
  await userEvent.click(screen.getByText('Advanced'))
  expect(await screen.findByLabelText('GPU')).toHaveValue('dri')
  expect(screen.getByLabelText(/Route through the VPN container/)).toBeChecked()
  await userEvent.selectOptions(screen.getByLabelText('GPU'), 'none')
  await userEvent.click(screen.getByLabelText(/Route through the VPN container/))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  const body = JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)
  expect(body.options.gpu).toBe('none')
  expect(body.options.vpn.enabled).toBe(false)
})

test('a guardrail 409 shows the API message and points at re-saving the definition', async () => {
  stubFetch({
    'POST /api/apps/plex/install': res({ code: 'guardrail_confirmation_required', message: 'plex needs its guardrails confirmed again', detail: { guardrails: [] } }, 409),
  })
  show()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('confirmed again. Open the custom app and save it again to confirm.')
})

// WP-84b (ADR-077): the unsupported row and the Plex note in the Advanced settings
test('an app that cannot use a VPN shows why in the Advanced settings, read-only', async () => {
  stubFetch({ 'GET /api/apps/plex/options': res({ app: 'plex', options: {}, gpu_modes: null }) })
  show({ ...choice, missing_requires: [], vpn_unsupported: 'it terminates its own WireGuard tunnel' })
  await userEvent.click(screen.getByText('Advanced'))
  expect(await screen.findByTestId('vpn-unsupported')).toHaveTextContent("VPN — Can't run behind a VPN: it terminates its own WireGuard tunnel")
  expect(screen.queryByLabelText(/Route through the VPN container/)).toBeNull()
  expect(screen.queryByText('Nothing to choose for this app.')).toBeNull()
})

test('a VPN-capable plex install shows no unsupported row, and the Plex note once the VPN is on', async () => {
  stubFetch({ 'GET /api/apps/plex/options': res({ app: 'plex', options: {}, gpu_modes: null }) })
  show({ ...choice, capabilities: ['vpn'], missing_requires: [], vpn_unsupported: null })
  await userEvent.click(screen.getByText('Advanced'))
  const toggle = await screen.findByLabelText(/Route through the VPN container/)
  expect(screen.queryByTestId('vpn-unsupported')).toBeNull()
  expect(screen.queryByText(/not reachable/)).toBeNull()
  await userEvent.click(toggle)
  expect(screen.getByText('plex is behind the VPN: "not reachable" on its Remote Access page is expected')).toBeInTheDocument()
  expect(screen.queryByText(/provider forwards a port/)).toBeNull() // no host ports before the install
})

test('an app host that is a stored external route offers Replace external route and sends take_over_route', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 8 }, 202) })
  show({ missing_requires: [], route_takeovers: ['plex'] })
  await userEvent.click(screen.getByLabelText(/Replace external route plex/))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm install' }))
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual(
    { with_requires: false, take_over_route: 'plex' })
})

test('without a stored route there is no Replace checkbox', () => {
  show()
  expect(screen.queryByLabelText(/Replace external route/)).toBeNull()
})

// -- WP-262: installing with no domain -----------------------------------------------------------------------

const NO_LOGIN = 'Plex has no login of its own, and a LAN port skips the Stackhull sign-in: anyone on your network can open it.'
const FIRST_VISITOR = 'On a LAN port, whoever opens Plex first creates its administrator, and that can be anyone on your network: create the account right after the install.'
const NEEDS_HTTPS = 'Plex needs https and a LAN port is plain http, so its web page may not work properly there: set a domain to use it fully.'
/** What the preview names for an app that has `codes` on a LAN port (the sentence of each, whatever the mode). */
const lanRisks = (...codes: ('no_login' | 'first_visitor_admin' | 'needs_https')[]) => {
  const all = { no_login: NO_LOGIN, first_visitor_admin: FIRST_VISITOR, needs_https: NEEDS_HTTPS }
  return { lan_risk_messages: Object.fromEntries(codes.map((c) => [c, all[c]])) }
}
/** The preview of a host with no domain: `exposure` is what a new install takes (the LAN fallback, or nothing). */
const noDomain = (exposure: Record<string, unknown>, over = {}) => ({
  missing_requires: [], capabilities: [], one_shot: [], one_shot_labels: {},
  auth: { mode: 'sso', allowed: ['sso'], bypass_paths: [] },
  exposure: { url: '', needs_domain: false, lan_without_login: false, own_login: true, lan_risks: [], lan_risk_messages: {}, ...exposure },
  ...over,
})
/** Like `show`, inside a router: the "needs a domain" line links to the Domain settings. */
function showRouted(over: Record<string, unknown>) {
  const onStarted = vi.fn()
  render(
    <MemoryRouter initialEntries={['/store']}>
      <InstallDialog preview={{ ...preview, ...over }} name="Plex" onClose={vi.fn()} onStarted={onStarted} />
      <Where />
    </MemoryRouter>,
  )
  return { onStarted }
}
const confirmInstall = () => screen.getByRole('button', { name: 'Confirm install' })

test('an app that needs a domain cannot be confirmed: the button is off, with the reason and a link to Domain settings', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 1 }, 202) })
  showRouted(noDomain({ mode: 'domain', allowed: ['domain'], needs_domain: true }))
  expect(confirmInstall()).toBeDisabled()
  // the description is computed with spaces around the inline link, hence the pattern
  expect(confirmInstall()).toHaveAccessibleDescription(/^Needs a domain: set a domain in Networking, Domain & certs ?\.$/)
  const link = screen.getByRole('link', { name: 'set a domain in Networking, Domain & certs' })
  expect(link).toHaveAttribute('href', '/settings/domain')
  await userEvent.click(confirmInstall())
  expect(sent(f, 'POST /api/apps/plex/install')).toBeUndefined()
  await userEvent.click(link)
  expect(screen.getByTestId('where')).toHaveTextContent('/settings/domain')
})

test('when another exposure is allowed the reason points at Advanced, and choosing one lifts the block and is sent', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 2 }, 202) })
  const { onStarted } = showRouted(noDomain({ mode: 'domain', allowed: ['domain', 'internal'], needs_domain: true }))
  expect(confirmInstall()).toHaveAccessibleDescription(
    /^Needs a domain: set a domain in Networking, Domain & certs ?, or choose another exposure under Advanced\.$/)
  await userEvent.click(screen.getByText('Advanced'))
  expect(screen.getByLabelText('Exposure')).toHaveValue('domain')
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'internal')
  expect(confirmInstall()).toBeEnabled()
  expect(screen.queryByText(/Needs a domain/)).toBeNull()
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'domain') // back to the one that cannot work
  expect(confirmInstall()).toBeDisabled()
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'internal')
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false, exposure: 'internal' })
  expect(onStarted).toHaveBeenCalledWith(2)
})

test('the exposure select starts on the one a new install takes, and sends nothing unless it is changed', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 3 }, 202) })
  show(noDomain({ mode: 'lan', allowed: ['domain', 'lan'], url: 'http://host:32400' }))
  expect(screen.getByText('lan at http://host:32400')).toBeInTheDocument()
  await userEvent.click(screen.getByText('Advanced'))
  expect(screen.getByLabelText('Exposure')).toHaveValue('lan')
  expect(confirmInstall()).toBeEnabled()
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false })
})

test('a LAN port on an app with no login of its own shows the warning, as the fallback and when picked in Advanced', async () => {
  show(noDomain({ mode: 'lan', allowed: ['domain', 'lan'], lan_without_login: true, own_login: false, lan_risks: ['no_login'], ...lanRisks('no_login') }))
  expect(screen.getByText(NO_LOGIN)).toBeInTheDocument()
  expect(confirmInstall()).toBeEnabled() // a warning, not a refusal
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'domain')
  expect(screen.queryByText(NO_LOGIN)).toBeNull()
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'lan')
  expect(screen.getByText(NO_LOGIN)).toBeInTheDocument()
})

test('picking LAN for a no-login app that would install on the domain shows the warning', async () => {
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], own_login: false, ...lanRisks('no_login') }))
  expect(screen.queryByText(NO_LOGIN)).toBeNull()
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'lan')
  expect(screen.getByText(NO_LOGIN)).toBeInTheDocument()
})

test('an app with a login of its own never shows the warning on the LAN', async () => {
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], own_login: true }))
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'lan')
  expect(screen.queryByText(NO_LOGIN)).toBeNull()
})

// -- WP-261c: every LAN risk is a warning, and Confirm acknowledges what was shown ----------------------------------

test('a first-visitor-admin app and an https-only app each warn on a LAN port, one line per risk', async () => {
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], ...lanRisks('first_visitor_admin', 'needs_https') }))
  expect(screen.queryByText(FIRST_VISITOR)).toBeNull()
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'lan')
  expect(screen.getByText(FIRST_VISITOR)).toBeInTheDocument()
  expect(screen.getByText(NEEDS_HTTPS)).toBeInTheDocument()
  expect(screen.getByText('Installing Plex accepts the warnings above.')).toBeInTheDocument()
})

test('Confirm on a warned LAN port sends the app in acknowledge', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 9 }, 202) })
  show(noDomain({ mode: 'lan', allowed: ['domain', 'lan'], lan_risks: ['no_login'], ...lanRisks('no_login') }))
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false, acknowledge: ['plex'] })
})

test('a LAN port picked in Advanced is acknowledged, and going back to the domain takes the acknowledgement away', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 10 }, 202) })
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], ...lanRisks('needs_https') }))
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'lan')
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'domain')
  await userEvent.click(confirmInstall())
  // the domain was chosen back: no LAN risk on screen, so nothing is acknowledged
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false })
})

test('an install on a domain, or of an app with no risk, sends no acknowledge', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 11 }, 202) })
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], ...lanRisks('no_login') }))
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false })
})

test('a 422 that wants the acknowledgement shows the server message and Confirm stays available', async () => {
  const message = 'Acknowledge the risk first. Plex needs https and a LAN port is plain http.'
  stubFetch({ 'POST /api/apps/plex/install': res({ code: 'validation_error', message, detail: { apps: ['plex'] } }, 422) })
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], own_login: true }))
  await userEvent.click(confirmInstall())
  expect(await screen.findByRole('alert')).toHaveTextContent(message)
  expect(confirmInstall()).toBeEnabled()
})

test('an installed app is never blocked: a re-install keeps the exposure it has', () => {
  show(noDomain({ mode: 'lan', allowed: ['domain', 'lan'], needs_domain: true }, { installed: true }))
  expect(confirmInstall()).toBeEnabled()
  expect(screen.queryByText(/Needs a domain/)).toBeNull()
})

test('a preview from before these fields shows no warning and blocks nothing', () => {
  show()
  expect(confirmInstall()).toBeEnabled()
  expect(screen.queryByText(/Needs a domain/)).toBeNull()
  expect(screen.queryByText(NO_LOGIN)).toBeNull()
})

// -- WP-261i: where the app's login leaves it -------------------------------------------------------------------------

test('an app that keeps its own login says so, and Stackhull creating the admin is named', () => {
  show({
    exposure: { mode: 'domain', allowed: ['domain'], own_login: true },
    auth: { mode: 'app', allowed: ['sso', 'app'], bypass_paths: [], creates_admin: true },
  })
  expect(screen.getByText('Uses its own login (Stackhull creates the admin)')).toBeInTheDocument()
})

test('a login-policy app says the Stackhull sign-in stands in until its own login is confirmed', () => {
  show({
    exposure: { mode: 'domain', allowed: ['domain'], own_login: true },
    auth: { mode: 'sso', allowed: ['sso', 'app'], bypass_paths: [], login_policy: true, creates_admin: true },
  })
  expect(screen.getByText('Securing… then switches to its own login')).toBeInTheDocument()
  expect(screen.queryByText(/Uses its own login/)).not.toBeInTheDocument()
})

// -- WP-261g: a domain with no Stackhull sign-in in front is a risk too ------------------------------------------------------

const DOMAIN_VISITOR = 'Anyone on the internet who opens Plex before you finish its setup becomes its admin. Finish setup right after install.'
const domainRisk = { domain_risk_messages: { first_visitor_admin: DOMAIN_VISITOR }, ...lanRisks('first_visitor_admin') }
const ownLoginOnly = { auth: { mode: 'app', allowed: ['app'], bypass_paths: [] } }

test('an app on a domain with only its own login warns in the domain words, and Confirm acknowledges it', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 12 }, 202) })
  show(noDomain({ mode: 'domain', allowed: ['domain'], lan_risks: ['first_visitor_admin'], ...domainRisk }, ownLoginOnly))
  expect(screen.getByText(DOMAIN_VISITOR)).toBeInTheDocument()
  expect(screen.queryByText(FIRST_VISITOR)).toBeNull() // the LAN sentence is not the one for a domain
  expect(screen.getByText('Installing Plex accepts the warning above.')).toBeInTheDocument()
  expect(confirmInstall()).toBeEnabled() // a warning, not a refusal
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false, acknowledge: ['plex'] })
})

test('an app behind SSO on a domain warns only while its own login is the only one in front of it', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 13 }, 202) })
  show(noDomain({ mode: 'domain', allowed: ['domain'], ...domainRisk }, { auth: { mode: 'sso', allowed: ['sso', 'app'], bypass_paths: [] } }))
  expect(screen.queryByText(DOMAIN_VISITOR)).toBeNull() // SSO is in front: nothing to accept
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off Stackhull login' }))
  expect(screen.getByText(DOMAIN_VISITOR)).toBeInTheDocument()
  await userEvent.click(screen.getByLabelText('Require Stackhull login')) // back to SSO: the warning goes, and so does the acknowledgement
  expect(screen.queryByText(DOMAIN_VISITOR)).toBeNull()
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off Stackhull login' }))
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string))
    .toEqual({ with_requires: false, auth_mode: 'app', acknowledge: ['plex'] })
})

test('a domain with SSO in front sends no acknowledge', async () => {
  const f = stubFetch({ 'POST /api/apps/plex/install': res({ job_id: 14 }, 202) })
  show(noDomain({ mode: 'domain', allowed: ['domain'], ...domainRisk }, { auth: { mode: 'sso', allowed: ['sso', 'app'], bypass_paths: [] } }))
  await userEvent.click(confirmInstall())
  expect(JSON.parse(sent(f, 'POST /api/apps/plex/install')?.body as string)).toEqual({ with_requires: false })
})

test('moving an own-login-only app from its domain to a LAN port swaps the domain sentence for the LAN one', async () => {
  show(noDomain({ mode: 'domain', allowed: ['domain', 'lan'], lan_risks: ['first_visitor_admin'], ...domainRisk }, ownLoginOnly))
  expect(screen.getByText(DOMAIN_VISITOR)).toBeInTheDocument()
  await userEvent.click(screen.getByText('Advanced'))
  await userEvent.selectOptions(screen.getByLabelText('Exposure'), 'lan')
  expect(screen.queryByText(DOMAIN_VISITOR)).toBeNull()
  expect(screen.getByText(FIRST_VISITOR)).toBeInTheDocument()
})
