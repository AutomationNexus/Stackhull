import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { configureClient, type Schemas } from '../../../api/client'
import { res, sent, stubFetch } from '../../../test/helpers'
import { Settings } from './Settings'

beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => {
  vi.unstubAllGlobals()
  configureClient({ onUnauthorized: () => {}, requestReauth: async () => false })
})

const app = (over: Partial<Schemas['AppDetail']> = {}) => ({
  id: 'qbit', name: 'qBittorrent', group: 'downloads', requires: [], installed: true, has_icon: false, manifest_version: 1,
  last_job: null, deployment: null, containers: [], addresses: [], binds: [], capabilities: ['gpu', 'vpn'],
  vpn_namespace_stale: false, vpn_applied: true, ...over,
}) as Schemas['AppDetail']
const preview = res({
  app: 'qbit', installed: true, missing_requires: [], order: ['qbit'], requires: [], will_connect_to: [], one_shot: [],
  capabilities: ['gpu', 'vpn'], storage: {}, exposure: { mode: 'domain', allowed: ['domain'], url: 'https://q.example.com' },
  auth: { mode: 'sso', allowed: ['sso', 'app'], bypass_paths: [] },
})
const options = res({
  app: 'qbit', options: { gpu: 'none', vpn: { enabled: false, wireguard_private_key: { set: true } }, mount_sources: { media: '/old/media' } },
  gpu_modes: { none: { available: true, hint: null }, dri: { available: false, hint: 'No /dev/dri on this host' }, nvidia: { available: false, hint: 'No NVIDIA runtime' } },
})
const address = res({
  app: 'qbit', exposure: 'domain', auth_mode: 'sso', domain: true,
  options: [
    { exposure: 'internal', current: false, auth_mode: 'sso', signin: 'none', risks: [], messages: {}, url: null, lan_port: null, refusal: null, refusal_code: null },
    { exposure: 'domain', current: true, auth_mode: 'sso', signin: 'cs', risks: [], messages: {}, url: 'https://q.example.com', lan_port: null, refusal: null, refusal_code: null },
  ],
})
const routes = () => ({
  'POST /api/apps/qbit/install/preview': preview,
  'GET /api/apps/qbit/options': options,
  'GET /api/apps/qbit/exposure': address,
  'GET /api/updates': res([{ app: 'qbit', auto_update_app: true, profile: 'safe' }]),
  'GET /api/apps/qbit/options/network': res({}),
})
const show = (busy = false, over = {}) => {
  const onJob = vi.fn()
  render(<Settings app={app(over)} busy={busy} onJob={onJob} onChanged={vi.fn()} />)
  return onJob
}

test('shows the Address control, the login toggle, update profile, unavailable GPU hints and read-only mounts', async () => {
  stubFetch(routes())
  show()
  expect(await screen.findByRole('group', { name: 'Address' })).toBeInTheDocument()
  expect(screen.getByLabelText('Domain (current)')).toBeChecked()
  expect(screen.getByRole('group', { name: 'Update profile' })).toBeInTheDocument()
  expect(screen.getByRole('radio', { name: 'Safe auto' })).toBeChecked()
  expect(screen.getByText('dri: No /dev/dri on this host')).toBeInTheDocument()
  expect(screen.getByText(/media -> \/old\/media .*read-only/)).toBeInTheDocument()
})

test('the Address control moves the app: PUT exposure, then follow the job it queues', async () => {
  const f = stubFetch({ ...routes(), 'PUT /api/apps/qbit/exposure': res({ job_id: 9 }, 202) })
  const onJob = show()
  await userEvent.click(await screen.findByLabelText('Internal'))
  await userEvent.click(screen.getByRole('button', { name: 'Move' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(9))
  const req = sent(f, 'PUT /api/apps/qbit/exposure')
  expect(JSON.parse(String(req?.body))).toEqual({ exposure: 'internal', acknowledge: [] })
  expect(req?.headers['X-CSRF-Token']).toBe('tok')
})

test('Save sends gpu and vpn only, omits an untouched credential, and Apply now redeploys', async () => {
  const f = stubFetch({
    ...routes(),
    'PUT /api/apps/qbit/options': res({ app: 'qbit', options: {}, changed: ['vpn'], pending_redeploy: true, warnings: [] }),
    'POST /api/apps/qbit/redeploy': res({ job_id: 5 }, 202),
  })
  const onJob = show()
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' })) // turning the VPN on joins the shared VPN
  expect(await screen.findByText('Saved: vpn.')).toBeInTheDocument()
  const body = JSON.parse(String(sent(f, 'PUT /api/apps/qbit/options')?.body))
  expect(Object.keys(body).sort()).toEqual(['gpu', 'vpn'])
  expect(body.vpn.enabled).toBe(true)
  expect(body.vpn).not.toHaveProperty('wireguard_private_key')
  await userEvent.click(screen.getByRole('button', { name: 'Apply now' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(5))
})

test('a 422 from the options PUT is shown under its field', async () => {
  stubFetch({
    ...routes(),
    'PUT /api/apps/qbit/options': res({
      code: 'validation_error', message: 'invalid options',
      detail: { errors: [{ loc: ['vpn', 'mode'], msg: 'unknown provider', type: 'value_error' }] },
    }, 422),
  })
  show()
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' })) // turning the VPN on joins the shared VPN
  expect(await screen.findByText('unknown provider')).toBeInTheDocument()
})

test('the login toggle PUTs auth-mode; a 409 shows the remedy', async () => {
  const f = stubFetch({
    ...routes(),
    'PUT /api/apps/qbit/auth-mode': res({ code: 'app_login_off', message: 'Turn it on in the app, then try again.' }, 409),
  })
  show(false, { name: 'qBittorrent' })
  await userEvent.click(await screen.findByLabelText('Require Stackhull login'))
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off Stackhull login' })) // domain exposure asks first
  expect(await screen.findByText('Turn it on in the app, then try again.')).toBeInTheDocument()
  expect(JSON.parse(String(sent(f, 'PUT /api/apps/qbit/auth-mode')?.body))).toEqual({ mode: 'app' })
})

test.each([['Pinned', 'pinned'], ['Notify', 'notify'], ['Manual', 'manual']])('choosing %s PUTs the %s update profile', async (label, profile) => {
  const f = stubFetch({ ...routes(), 'PUT /api/updates/policy/qbit': res({ app: 'qbit', auto_update: false, profile }) })
  show()
  await userEvent.click(await screen.findByRole('radio', { name: label }))
  await waitFor(() => expect(JSON.parse(String(sent(f, 'PUT /api/updates/policy/qbit')?.body))).toEqual({ profile }))
  await waitFor(() => expect(screen.getByRole('radio', { name: label })).toBeChecked())
})

test('busy disables the save and update profile controls', async () => {
  stubFetch(routes())
  show(true)
  expect(await screen.findByRole('radio', { name: 'Safe auto' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Save settings' })).toBeDisabled()
})

test('an app that is not installed points at the store', () => {
  stubFetch({})
  show(false, { installed: false })
  expect(screen.getByText(/Install this app from the store/)).toBeInTheDocument()
})

test('a save that changes the stored options keeps its note and Apply now after the reload', async () => {
  let reads = 0
  const changed = res({ app: 'qbit', options: { gpu: 'none', vpn: { enabled: true } }, gpu_modes: null })
  stubFetch({
    ...routes(),
    'GET /api/apps/qbit/options': () => (reads++ ? changed : options),
    'PUT /api/apps/qbit/options': res({ app: 'qbit', options: {}, changed: ['vpn'], pending_redeploy: true, warnings: [] }),
  })
  show()
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' })) // turning the VPN on joins the shared VPN
  await waitFor(() => expect(reads).toBe(2))
  expect(await screen.findByText('Saved: vpn.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Apply now' })).toBeInTheDocument()
})

test('the update profile follows a policy that loads after the form', async () => {
  let answer: (r: unknown) => void = () => {}
  const late = new Promise((r) => { answer = r })
  stubFetch({ ...routes(), 'GET /api/updates': (() => late) as never })
  show()
  expect(await screen.findByRole('radio', { name: 'Safe auto' })).toBeDisabled()
  answer(res([{ app: 'qbit', auto_update_app: true, profile: 'notify' }]))
  await waitFor(() => expect(screen.getByRole('radio', { name: 'Notify' })).toBeChecked())
})

test('Enter in a network field does not save the options form', async () => {
  const f = stubFetch({ ...routes(), 'GET /api/apps/qbit/options/network': res({ static_v4: null, static_v6: null, binds: [], attach: [] }) })
  show()
  await userEvent.type(await screen.findByLabelText('Extra networks'), 'media{Enter}')
  expect(sent(f, 'PUT /api/apps/qbit/options')).toBeUndefined()
})

// D22: the per-app VPN is a toggle; joining or leaving the shared VPN names its restart cost
const tunnel = res({ options: {}, problems: [], members: ['prowlarr'], deployed: ['prowlarr', 'sonarr'], running: true, pending_redeploy: false })
const withVpn = (vpn: Record<string, unknown>) => res({ app: 'qbit', options: { gpu: 'none', vpn }, gpu_modes: null })
const showRouted = () => render(<MemoryRouter><Settings app={app()} busy={false} onJob={vi.fn()} onChanged={vi.fn()} /></MemoryRouter>)
const savedOk = res({ app: 'qbit', options: {}, changed: ['vpn.enabled'], pending_redeploy: true, warnings: [] })

test('joining the shared VPN names the restart cost before the save and sends only enabled', async () => {
  const f = stubFetch({ ...routes(), 'GET /api/apps/qbit/options': withVpn({ enabled: false }), 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': savedOk })
  showRouted()
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  expect(await screen.findByRole('link', { name: 'Shared VPN' })).toHaveAttribute('href', '/settings/vpn')
  expect(screen.queryByLabelText('Provider')).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
  const dialog = screen.getByRole('alertdialog', { name: 'Change the VPN tunnel?' })
  expect(dialog).toHaveTextContent('qBittorrent joins the shared VPN: 3 apps restart')
  expect(sent(f, 'PUT /api/apps/qbit/options')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' }))
  expect(await screen.findByText('Saved: vpn.enabled.')).toBeInTheDocument()
  expect(JSON.parse(String(sent(f, 'PUT /api/apps/qbit/options')?.body)).vpn).toEqual({ enabled: true, lan_subnets: [] })
})

test('leaving the shared VPN counts the leaver, and Cancel saves nothing', async () => {
  const f = stubFetch({
    ...routes(), 'GET /api/apps/qbit/options': withVpn({ enabled: true }),
    'GET /api/vpn': res({ options: {}, problems: [], members: ['prowlarr', 'qbit'], deployed: ['prowlarr', 'qbit'], running: true, pending_redeploy: false }),
  })
  showRouted()
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
  expect(screen.getByRole('alertdialog', { name: 'Change the VPN tunnel?' })).toHaveTextContent('qBittorrent leaves the shared VPN: 2 apps restart')
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(sent(f, 'PUT /api/apps/qbit/options')).toBeUndefined()
})

test('a save that keeps the toggle asks nothing and never sends a stored legacy_own or tunnel field back', async () => {
  const f = stubFetch({
    ...routes(), 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': savedOk,
    'GET /api/apps/qbit/options': withVpn({ enabled: true, mode: 'own', provider: 'mullvad', legacy_own: { provider: 'mullvad' } }),
  })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  await waitFor(() => expect(sent(f, 'PUT /api/apps/qbit/options')).toBeDefined())
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(JSON.parse(String(sent(f, 'PUT /api/apps/qbit/options')?.body)).vpn).toEqual({ enabled: true, lan_subnets: [] })
})

test('an unconfigured shared VPN shows the warning badge on the app', async () => {
  stubFetch({ ...routes(), 'GET /api/vpn': res({ options: {}, problems: [{ path: 'vpn.provider', message: 'required' }], members: [], deployed: [], running: false, pending_redeploy: false }) })
  showRouted()
  expect(await screen.findByText('shared VPN not configured — set it up first')).toBeInTheDocument()
})

test('a 422 on vpn.mode from the save is shown on the VPN group', async () => {
  const msg = 'the per-app tunnel is gone: set the tunnel up on the shared VPN'
  stubFetch({
    ...routes(), 'GET /api/apps/qbit/options': withVpn({ enabled: true }), 'GET /api/vpn': tunnel,
    'PUT /api/apps/qbit/options': res({
      code: 'validation_error', message: 'invalid options',
      detail: { errors: [{ loc: ['vpn', 'mode'], msg, type: 'value_error' }] },
    }, 422),
  })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  expect(await screen.findByText(msg)).toBeInTheDocument()
})

// WP-84b (ADR-077): the unsupported row, the Plex note, the port-forwarding hint and the verbatim 422s
const unsupported = 'it is the edge: every other app routes through it'

test('an app that cannot use a VPN shows why, read-only, and no VPN toggle', async () => {
  stubFetch(routes())
  show(false, { capabilities: [], vpn_unsupported: unsupported })
  expect(await screen.findByTestId('vpn-unsupported')).toHaveTextContent(`VPN — Can't run behind a VPN: ${unsupported}`)
  expect(screen.queryByLabelText(/Route through the VPN container/)).toBeNull()
  expect(screen.queryByRole('button', { name: 'Save settings' })).toBeNull()
})

test('an app that can use a VPN shows no unsupported row', async () => {
  stubFetch(routes())
  show()
  expect(await screen.findByLabelText(/Route through the VPN container/)).toBeInTheDocument()
  expect(screen.queryByTestId('vpn-unsupported')).toBeNull()
})

const bind = (container_port: number, proto = 'tcp', family = 'v4') =>
  ({ container: 'main', container_port, proto, family, host_ip: '0.0.0.0', host_port: container_port })

test('published non-web host ports get the port-forwarding hint once the VPN is on', async () => {
  stubFetch(routes())
  show(false, { binds: [bind(6881), bind(6881, 'udp'), bind(6881, 'tcp', 'v6')] })
  const toggle = await screen.findByLabelText(/Route through the VPN container/)
  expect(screen.queryByText(/provider forwards a port/)).toBeNull()
  await userEvent.click(toggle)
  expect(screen.getByText('Behind the VPN, 6881/tcp, 6881/udp take no incoming internet connections unless the VPN provider forwards a port.')).toBeInTheDocument()
})

test('a lan app whose only host port is its web UI gets no port-forwarding hint', async () => {
  stubFetch({
    ...routes(),
    'POST /api/apps/qbit/install/preview': res({
      app: 'qbit', installed: true, missing_requires: [], order: ['qbit'], requires: [], will_connect_to: [], one_shot: [],
      capabilities: ['vpn'], storage: {}, exposure: { mode: 'lan', allowed: ['lan'], url: 'http://cs.example.com:8080' },
      auth: { mode: 'app', allowed: ['app'], bypass_paths: [] },
    }),
  })
  show(false, { binds: [bind(8080)] })
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  expect(screen.queryByText(/provider forwards a port/)).toBeNull()
})

test('plex behind the VPN carries the expected "not reachable" note', async () => {
  stubFetch({ ...routes(), 'POST /api/apps/plex/install/preview': preview, 'GET /api/apps/plex/options': options,
    'GET /api/apps/plex/options/network': res({}), 'GET /api/vpn': tunnel })
  render(<MemoryRouter><Settings app={app({ id: 'plex', name: 'Plex' })} busy={false} onJob={vi.fn()} onChanged={vi.fn()} /></MemoryRouter>)
  const toggle = await screen.findByLabelText(/Route through the VPN container/)
  expect(screen.queryByText(/not reachable/)).toBeNull()
  await userEvent.click(toggle)
  const note = 'plex is behind the VPN: "not reachable" on its Remote Access page is expected'
  expect(screen.getByText(note)).toBeInTheDocument()
  expect(screen.getByText(note).textContent).not.toMatch(/https?:|example/)
})

test('another app behind the VPN gets no Plex note', async () => {
  stubFetch(routes())
  show()
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  expect(screen.queryByText(/not reachable/)).toBeNull()
})

// WP-345b: a new LAN subnet that holds the Stackhull network answers 409 until the same body is re-sent acknowledged
const lanRefusal = (paths = ['vpn.lan_subnets[0]']) => res({
  code: 'guardrail_confirmation_required', message: 'a LAN subnet contains the Stackhull network: confirm it', detail: { lan_subnets: paths },
}, 409)
const optionPuts = (f: ReturnType<typeof stubFetch>) =>
  f.mock.calls.filter((c) => c[0] === '/api/apps/qbit/options' && c[1]?.method === 'PUT').map((c) => JSON.parse(String(c[1]?.body)))
const WIDE = withVpn({ enabled: true, lan_subnets: ['192.168.1.0/24', '10.0.0.0/8'] })

test('a LAN subnet that holds the Stackhull network asks first, then re-sends the same body acknowledged', async () => {
  let n = 0
  const f = stubFetch({
    ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel,
    'PUT /api/apps/qbit/options': () => (n++ === 0 ? lanRefusal(['vpn.lan_subnets[1]']) : savedOk),
  })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  const dialog = await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  expect(dialog).toHaveTextContent('10.0.0.0/8')
  expect(dialog).not.toHaveTextContent('192.168.1.0/24') // the index names the entry, not the whole list
  expect(dialog).toHaveTextContent('Traffic to this subnet skips the VPN: every app whose Stackhull address is inside it would bypass the tunnel.')
  expect(screen.queryByRole('alert')).toBeNull() // a confirmation, not a failure
  expect(screen.queryByText(/Saved/)).toBeNull()
  expect(optionPuts(f)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Save settings' })).toBeDisabled()
  expect(dialog).toHaveAccessibleDescription(/^Traffic to this subnet skips the VPN/)
  expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus() // the least destructive button: a repeated Enter cannot confirm it unread
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' }))
  expect(await screen.findByText('Saved: vpn.enabled.')).toBeInTheDocument()
  const [first, second] = optionPuts(f)
  expect(first).not.toHaveProperty('acknowledge')
  expect(first.vpn).toEqual({ enabled: true, lan_subnets: ['192.168.1.0/24', '10.0.0.0/8'] })
  expect(second).toEqual({ ...first, acknowledge: ['vpn.lan_subnets'] })
  expect(optionPuts(f)).toHaveLength(2)
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(screen.getByRole('button', { name: 'Save settings' })).toBeEnabled()
})

test('the LAN confirm sends what was refused even if the form changed behind it, and Enter does not save again', async () => {
  const f = stubFetch({ ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': lanRefusal(['vpn.lan_subnets[1]']) })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await userEvent.type(screen.getByLabelText('LAN subnets'), ', 172.16.0.0/12{Enter}')
  expect(optionPuts(f)).toHaveLength(1) // Enter in a field cannot submit past the open dialog
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' }))
  await waitFor(() => expect(optionPuts(f)).toHaveLength(2))
  expect(optionPuts(f)[1].vpn.lan_subnets).toEqual(['192.168.1.0/24', '10.0.0.0/8'])
})

test('Cancel on the LAN confirm saves nothing and frees the Save button', async () => {
  const f = stubFetch({ ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': lanRefusal() })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(optionPuts(f)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Save settings' })).toBeEnabled()
  expect(screen.getByLabelText('LAN subnets')).toHaveFocus() // back to the field the operator was fixing
})

test('Escape on the LAN confirm is Cancel: nothing is sent and the focus returns to the LAN subnets field', async () => {
  const f = stubFetch({ ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': lanRefusal() })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await userEvent.keyboard('{Escape}')
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(optionPuts(f)).toHaveLength(1)
  expect(screen.getByLabelText('LAN subnets')).toHaveFocus()
})

test('a double submit sends once, and the confirm still re-sends that one body', async () => {
  let n = 0
  let release: (r: unknown) => void = () => {}
  const held = new Promise((r) => { release = r })
  const f = stubFetch({
    ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel,
    'PUT /api/apps/qbit/options': (() => (n++ === 0 ? held : lanRefusal(['vpn.lan_subnets[0]']))) as never,
  })
  showRouted()
  const form = (await screen.findByRole('button', { name: 'Save settings' })).closest('form') as HTMLFormElement
  fireEvent.submit(form)
  fireEvent.submit(form) // a second submit while the first is in flight
  expect(optionPuts(f)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Save settings' })).toBeDisabled()
  release(lanRefusal(['vpn.lan_subnets[1]']))
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm and save' }))
  await waitFor(() => expect(optionPuts(f)).toHaveLength(2))
  expect(optionPuts(f)[1]).toEqual({ ...optionPuts(f)[0], acknowledge: ['vpn.lan_subnets'] })
})

test.each([
  ['a guardrail 409 with no LAN subnets in its detail', { code: 'guardrail_confirmation_required', message: 'plex needs its guardrails confirmed', detail: { guardrails: [] } }],
  ['a guardrail 409 with no detail at all', { code: 'guardrail_confirmation_required', message: 'plex needs its guardrails confirmed' }],
  ['a guardrail 409 whose lan_subnets is empty', { code: 'guardrail_confirmation_required', message: 'plex needs its guardrails confirmed', detail: { lan_subnets: [] } }],
  ['another 409 that happens to carry lan_subnets', { code: 'conflict', message: 'plex needs its guardrails confirmed', detail: { lan_subnets: ['vpn.lan_subnets[0]'] } }],
])('%s is the ordinary error, not a confirmation', async (_name, refusal) => {
  stubFetch({ ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': res(refusal, 409) })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('plex needs its guardrails confirmed')
  expect(screen.queryByRole('alertdialog')).toBeNull()
})

test('a LAN confirm that is refused again is shown as the error, not asked in a loop', async () => {
  const f = stubFetch({ ...routes(), 'GET /api/apps/qbit/options': WIDE, 'GET /api/vpn': tunnel, 'PUT /api/apps/qbit/options': lanRefusal(['vpn.lan_subnets[1]']) })
  showRouted()
  await userEvent.click(await screen.findByRole('button', { name: 'Save settings' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm and save' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('a LAN subnet contains the Stackhull network')
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(optionPuts(f)).toHaveLength(2)
})

// WP-324 (tests 4-5): a grandfathered internal app keeps its host ports from before the upgrade until the operator
// closes them or moves it to LAN; the notice lists the exact ports and both actions go through the existing paths.
const legacyPort: Schemas['LegacyPortOut'] = { container: 'main', container_port: 42069, proto: 'udp', host_port: 42069, families: ['v4', 'v6'], forward: 'required' }
const legacyView = (lanOver: Partial<Schemas['ExposureOptionOut']> = {}): Schemas['ExposureOut'] => ({
  app: 'qbit', exposure: 'internal', auth_mode: 'sso', domain: true,
  publish_legacy: true, legacy_ports: [legacyPort],
  options: [
    { exposure: 'internal', current: true, auth_mode: 'sso', signin: 'none', risks: [], messages: {}, url: null, lan_port: null, refusal: null, refusal_code: null, published: [], would_close: [] },
    { exposure: 'lan', current: false, auth_mode: 'app', signin: 'own', risks: [], messages: {}, url: null, lan_port: 8989, refusal: null, refusal_code: null, published: [], would_close: [], ...lanOver },
  ],
})

test('a grandfathered app lists its open ports; Close ports queues the close job and reloads', async () => {
  let reads = 0
  const onChanged = vi.fn()
  const onJob = vi.fn()
  const f = stubFetch({
    ...routes(),
    'GET /api/apps/qbit/exposure': () => (reads++, res(legacyView())),
    'POST /api/apps/qbit/ports/close': res({ job_id: 11 }, 202),
  })
  render(<Settings app={app()} busy={false} onJob={onJob} onChanged={onChanged} />)
  const region = await screen.findByRole('region', { name: 'Legacy host ports' })
  expect(region).toHaveTextContent('main 42069/udp on host 42069')
  await userEvent.click(within(region).getByRole('button', { name: 'Close ports' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(11))
  expect(sent(f, 'POST /api/apps/qbit/ports/close')).toBeDefined()
  expect(onChanged).toHaveBeenCalled()
  await waitFor(() => expect(reads).toBeGreaterThanOrEqual(2)) // reload() re-reads the exposure
})

// Audit WP-324 #1: the server clears `publish_legacy` inside the job, so the exposure is re-read when the job ENDS,
// without remounting the form (a remount would wipe drafts).
test('the notice follows the job to its end: the exposure is re-read, then the notice and its port lists go', async () => {
  let closed = false
  let reads = 0
  stubFetch({
    ...routes(),
    'GET /api/apps/qbit/exposure': () => (reads++, res(closed ? { ...legacyView(), publish_legacy: false, legacy_ports: [] } : legacyView())),
    'POST /api/apps/qbit/ports/close': res({ job_id: 11 }, 202),
  })
  const onJob = vi.fn()
  const ui = (busy: boolean, ended: number | null) => (
    <Settings app={app()} busy={busy} ended={ended} onJob={onJob} onChanged={vi.fn()} />
  )
  const { rerender } = render(ui(false, null))
  await userEvent.click(within(await screen.findByRole('region', { name: 'Legacy host ports' })).getByRole('button', { name: 'Close ports' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(11))
  rerender(ui(true, null)) // the parent follows the job
  const address = await screen.findByRole('group', { name: 'Address' })
  await waitFor(() => expect(reads).toBeGreaterThanOrEqual(2)) // the reload at acceptance
  expect(screen.getByRole('region', { name: 'Legacy host ports' })).toBeInTheDocument() // the job has not cleared it yet
  closed = true // the job ran: the server cleared the flag
  const before = reads
  rerender(ui(false, 11)) // the job ended
  await waitFor(() => expect(screen.queryByRole('region', { name: 'Legacy host ports' })).toBeNull())
  expect(reads).toBeGreaterThan(before)
  expect(screen.getByRole('group', { name: 'Address' })).toBe(address) // the form was not remounted
})

test('the close re-auth goes through the shared client: one retry, no local flow', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  let n = 0
  const onJob = vi.fn()
  const f = stubFetch({
    ...routes(),
    'GET /api/apps/qbit/exposure': res(legacyView()),
    'POST /api/apps/qbit/ports/close': () => (n++ === 0
      ? res({ code: 'reauth_required', message: 'Re-authenticate to continue.' }, 403)
      : res({ job_id: 12 }, 202)),
  })
  render(<Settings app={app()} busy={false} onJob={onJob} onChanged={vi.fn()} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Close ports' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(12))
  expect(requestReauth).toHaveBeenCalledTimes(1)
  expect(f.mock.calls.filter((c) => c[0] === '/api/apps/qbit/ports/close')).toHaveLength(2)
})

test('Move to LAN shows the LAN risks, needs the acknowledgement, and moves through the exposure PUT', async () => {
  const said = 'On a LAN port, qBittorrent\'s own login is not set up yet, so whoever opens it first takes control.'
  const f = stubFetch({
    ...routes(),
    'GET /api/apps/qbit/exposure': res(legacyView({ risks: ['first_visitor_admin'], messages: { first_visitor_admin: said } })),
    'PUT /api/apps/qbit/exposure': res({ job_id: 13 }, 202),
  })
  const onJob = vi.fn()
  render(<Settings app={app()} busy={false} onJob={onJob} onChanged={vi.fn()} />)
  const region = await screen.findByRole('region', { name: 'Legacy host ports' })
  expect(within(region).getByText(said)).toBeInTheDocument()
  const move = within(region).getByRole('button', { name: 'Move to LAN' })
  expect(move).toBeDisabled()
  await userEvent.click(within(region).getByRole('checkbox', { name: /I understand the risk/ }))
  await userEvent.click(move)
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(13))
  expect(JSON.parse(String(sent(f, 'PUT /api/apps/qbit/exposure')?.body))).toEqual({ exposure: 'lan', acknowledge: ['qbit'] })
})

test('a refused LAN option disables Move to LAN with the server sentence and offers Domain', async () => {
  stubFetch({
    ...routes(),
    'GET /api/apps/qbit/exposure': res(legacyView({
      refusal: 'qBittorrent has no login of its own, and a LAN port skips the Stackhull sign-in', refusal_code: 'lan_no_login',
    })),
  })
  render(<Settings app={app()} busy={false} onJob={vi.fn()} onChanged={vi.fn()} />)
  const region = await screen.findByRole('region', { name: 'Legacy host ports' })
  expect(within(region).getByRole('button', { name: 'Move to LAN' })).toBeDisabled()
  expect(region).toHaveTextContent('has no login of its own')
  expect(region).toHaveTextContent(/Domain/)
})

test('an app without grandfathered ports shows no notice', async () => {
  stubFetch(routes())
  render(<Settings app={app()} busy={false} onJob={vi.fn()} onChanged={vi.fn()} />)
  await screen.findByRole('group', { name: 'Address' })
  expect(screen.queryByRole('region', { name: 'Legacy host ports' })).toBeNull()
})

test('the join confirm keeps its restart count next to the notes', async () => {
  stubFetch({ ...routes(), 'GET /api/apps/qbit/options': withVpn({ enabled: false }), 'GET /api/vpn': tunnel })
  render(<MemoryRouter><Settings app={app({ binds: [bind(6881)] })} busy={false} onJob={vi.fn()} onChanged={vi.fn()} /></MemoryRouter>)
  await userEvent.click(await screen.findByLabelText(/Route through the VPN container/))
  expect(screen.getByText(/6881\/tcp take no incoming internet connections/)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
  expect(screen.getByRole('alertdialog', { name: 'Change the VPN tunnel?' })).toHaveTextContent('qBittorrent joins the shared VPN: 3 apps restart')
})
