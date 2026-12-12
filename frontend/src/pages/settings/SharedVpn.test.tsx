import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { NAV } from '../../nav'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { SharedVpn } from './SharedVpn'

beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => vi.unstubAllGlobals())

const creds = { wireguard_private_key: { set: true }, wireguard_preshared_key: { set: false }, openvpn_user: { set: false }, openvpn_password: { set: false } }
const tunnel = (over = {}) => ({
  options: { provider: 'mullvad', type: 'wireguard', wireguard_addresses: ['10.64.0.2/32'], lan_subnets: ['192.168.1.0/24'], ...creds },
  problems: [], members: ['prowlarr', 'qbittorrent'], deployed: ['prowlarr', 'sonarr'], running: true, pending_redeploy: false, ...over,
})
const open = () => renderAt(<SharedVpn />, '/settings/vpn')
const body = (f: ReturnType<typeof stubFetch>) => JSON.parse(String(sent(f, 'PUT /api/vpn')?.body))

test('the screen is in the nav under Networking', () => {
  expect(NAV).toContainEqual({ path: '/settings/vpn', label: 'Shared VPN', section: 'Networking' })
})

test('shows the tunnel state and each member, with a joiner and a leaver named', async () => {
  stubFetch({ 'GET /api/vpn': res(tunnel()) })
  open()
  expect(await screen.findByText('running')).toBeInTheDocument()
  const members = screen.getByRole('list', { name: 'Members' })
  expect(within(members).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
    'prowlarr on the tunnel', 'qbittorrent joins at its next redeploy', 'sonarr leaves at its next redeploy',
  ])
})

test('a tunnel that is not set up lists what is missing, and no member says so', async () => {
  stubFetch({ 'GET /api/vpn': res(tunnel({
    options: creds, members: [], deployed: [], running: false,
    problems: [{ path: 'vpn.provider', message: 'is required when the VPN is enabled' }],
  })) })
  open()
  expect(await screen.findByRole('list', { name: 'Not set up yet' })).toHaveTextContent('provider: is required when the VPN is enabled')
  expect(screen.getByText('not running')).toBeInTheDocument()
  expect(screen.getByText('No app is on the shared VPN yet.')).toBeInTheDocument()
})

test('credentials show set/not set, are never prefilled, and the PUT carries no per-app key', async () => {
  const f = stubFetch({
    'GET /api/vpn': res(tunnel()),
    'PUT /api/vpn': res({ ...tunnel({ pending_redeploy: true }), changed: ['vpn.wireguard_private_key'] }),
  })
  open()
  const key = await screen.findByLabelText(/WireGuard private key/) as HTMLInputElement
  expect(key).toHaveAttribute('type', 'password')
  expect(key.value).toBe('')
  expect(key).toHaveAttribute('placeholder', 'set; leave empty to keep')
  expect(screen.queryByLabelText(/Route through the VPN container/)).toBeNull()
  expect(screen.queryByLabelText('Tunnel')).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  const first = body(f)
  expect(first).not.toHaveProperty('enabled')
  expect(first).not.toHaveProperty('mode')
  expect(first).not.toHaveProperty('wireguard_private_key')
  expect(first).toMatchObject({ provider: 'mullvad', type: 'wireguard', wireguard_addresses: ['10.64.0.2/32'], lan_subnets: ['192.168.1.0/24'] })
  await userEvent.type(key, 'k-fake-private')
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  const last = JSON.parse(String(f.mock.calls.filter((c) => c[1]?.method === 'PUT').at(-1)?.[1]?.body))
  expect(last.wireguard_private_key).toBe('k-fake-private')
  expect(await screen.findByText('Saved: vpn.wireguard_private_key. Redeploy the shared VPN to apply it.')).toBeInTheDocument()
  expect((screen.getByLabelText(/WireGuard private key/) as HTMLInputElement).value).toBe('')
  expect(document.body).not.toHaveTextContent('k-fake-private')
})

// An optional port-forwarding toggle on the shared tunnel; qBittorrent's listen port is
// set to the forwarded one. Off by default, and a stored true shows checked.
test('the tunnel can ask the provider to forward a port; the saved body carries it', async () => {
  const f = stubFetch({
    'GET /api/vpn': res(tunnel()),
    'PUT /api/vpn': res({ ...tunnel({ pending_redeploy: true }), changed: ['vpn.port_forwarding'] }),
  })
  open()
  const forward = await screen.findByLabelText(/Ask the VPN provider to forward a port/)
  expect(forward).not.toBeChecked()
  expect(screen.getByText(/StackHull sets qBittorrent's listen port to the forwarded port/)).toBeInTheDocument()
  await userEvent.click(forward)
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  await waitFor(() => expect(body(f)).toMatchObject({ port_forwarding: true }))
})

test('a stored port-forwarding setting shows checked', async () => {
  stubFetch({ 'GET /api/vpn': res(tunnel({ options: { ...tunnel().options, port_forwarding: true } })) })
  open()
  expect(await screen.findByLabelText(/Ask the VPN provider to forward a port/)).toBeChecked()
})

// The server marks a group dirty when a sent key differs from the stored one, and a group saved before the toggle has no
// key at all: sending `false` would read as a change (None != False) and raise a redeploy for a setting nobody touched.
test('saving a group that never had port forwarding does not send the key', async () => {
  const f = stubFetch({
    'GET /api/vpn': res(tunnel()),
    'PUT /api/vpn': res({ ...tunnel(), changed: ['vpn.lan_subnets'] }),
  })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  await waitFor(() => expect(sent(f, 'PUT /api/vpn')).toBeDefined())
  expect(body(f)).not.toHaveProperty('port_forwarding')
})

test('toggling port forwarding on and back off before saving sends nothing for it', async () => {
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': res({ ...tunnel(), changed: [] }) })
  open()
  const forward = await screen.findByLabelText(/Ask the VPN provider to forward a port/)
  await userEvent.click(forward)
  await userEvent.click(forward)
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  await waitFor(() => expect(sent(f, 'PUT /api/vpn')).toBeDefined())
  expect(body(f)).not.toHaveProperty('port_forwarding')
})

test('a stored true that is left alone is not sent again, and unchecking it sends false', async () => {
  const f = stubFetch({
    'GET /api/vpn': res(tunnel({ options: { ...tunnel().options, port_forwarding: true } })),
    'PUT /api/vpn': res({ ...tunnel(), changed: [] }),
  })
  open()
  const forward = await screen.findByLabelText(/Ask the VPN provider to forward a port/)
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  await waitFor(() => expect(puts(f)).toHaveLength(1))
  expect(puts(f)[0]).not.toHaveProperty('port_forwarding') // unchanged: the stored true already stands
  await userEvent.click(forward)
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  await waitFor(() => expect(puts(f)).toHaveLength(2))
  expect(puts(f)[1]).toMatchObject({ port_forwarding: false })
})

test('a 422 from the PUT lands under the field it names', async () => {
  stubFetch({
    'GET /api/vpn': res(tunnel()),
    'PUT /api/vpn': res({
      code: 'validation_error', message: 'invalid VPN settings',
      detail: { errors: [{ loc: ['vpn', 'wireguard_addresses'], msg: 'is required for WireGuard', type: 'value_error' }] },
    }, 422),
  })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  expect(await screen.findByText('is required for WireGuard')).toBeInTheDocument()
  expect(screen.getByLabelText('WireGuard addresses')).toHaveAttribute('aria-invalid', 'true')
})

// a new LAN subnet that holds the StackHull network answers 409 until the same body is re-sent acknowledged
const lanRefusal = (paths = ['vpn.lan_subnets[0]']) => res({
  code: 'guardrail_confirmation_required', message: 'a LAN subnet contains the StackHull network: confirm it', detail: { lan_subnets: paths },
}, 409)
const puts = (f: ReturnType<typeof stubFetch>) =>
  f.mock.calls.filter((c) => c[0] === '/api/vpn' && c[1]?.method === 'PUT').map((c) => JSON.parse(String(c[1]?.body)))
const saved = res({ ...tunnel(), changed: ['vpn.lan_subnets'] })

test('a LAN subnet that holds the StackHull network asks first, then re-sends the same body acknowledged', async () => {
  let n = 0
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': () => (n++ === 0 ? lanRefusal(['vpn.lan_subnets[1]']) : saved) })
  open()
  const key = await screen.findByLabelText(/WireGuard private key/)
  await userEvent.type(key, 'k-fake-private')
  const lan = screen.getByLabelText('LAN subnets')
  await userEvent.type(lan, ', 10.0.0.0/8')
  await userEvent.click(screen.getByRole('button', { name: 'Save tunnel' }))
  const dialog = await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  expect(dialog).toHaveTextContent('10.0.0.0/8')
  expect(dialog).not.toHaveTextContent('192.168.1.0/24') // the index names the entry, not the whole list
  expect(dialog).toHaveTextContent('Traffic to this subnet skips the VPN: every app whose StackHull address is inside it would bypass the tunnel.')
  expect(screen.queryByRole('alert')).toBeNull() // a confirmation, not a failure
  expect(puts(f)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Save tunnel' })).toBeDisabled()
  expect(dialog).toHaveAccessibleDescription(/^Traffic to this subnet skips the VPN/)
  expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus() // the least destructive button: a repeated Enter cannot confirm it unread
  // write-only: the held body is state, never markup: no input value, no attribute and no text carries the key
  expect([...document.querySelectorAll('input')].some((i) => i.value.includes('k-fake-private'))).toBe(false)
  expect(document.body.innerHTML).not.toContain('k-fake-private')
  expect(document.body).not.toHaveTextContent('k-fake-private')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' }))
  expect(await screen.findByText('Saved: vpn.lan_subnets.')).toBeInTheDocument()
  const [first, second] = puts(f)
  expect(first).not.toHaveProperty('acknowledge')
  expect(first.lan_subnets).toEqual(['192.168.1.0/24', '10.0.0.0/8'])
  expect(second).toEqual({ ...first, acknowledge: ['vpn.lan_subnets'] }) // the typed credential rides along; nothing else changed
  expect(second.wireguard_private_key).toBe('k-fake-private')
  expect(puts(f)).toHaveLength(2)
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(document.body.innerHTML).not.toContain('k-fake-private')
  expect([...document.querySelectorAll('input')].some((i) => i.value.includes('k-fake-private'))).toBe(false)
})

test('the LAN confirm sends what was refused even if the form changed behind it, and Enter does not save again', async () => {
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': lanRefusal() })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await userEvent.type(screen.getByLabelText('LAN subnets'), ', 172.16.0.0/12{Enter}')
  expect(puts(f)).toHaveLength(1) // Enter in a field cannot submit past the open dialog
  await userEvent.click(screen.getByRole('button', { name: 'Confirm and save' }))
  await waitFor(() => expect(puts(f)).toHaveLength(2))
  expect(puts(f)[1].lan_subnets).toEqual(['192.168.1.0/24'])
})

test('Cancel on the LAN confirm saves nothing and frees the Save button', async () => {
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': lanRefusal() })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(puts(f)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Save tunnel' })).toBeEnabled()
  expect(screen.getByLabelText('LAN subnets')).toHaveFocus() // back to the field the operator was fixing
})

test('Escape on the LAN confirm is Cancel: nothing is sent and the focus returns to the LAN subnets field', async () => {
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': lanRefusal() })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  await screen.findByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await userEvent.keyboard('{Escape}')
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(puts(f)).toHaveLength(1)
  expect(screen.getByLabelText('LAN subnets')).toHaveFocus()
})

test('a double submit sends once, so the typed key is not dropped and the confirm still carries it', async () => {
  let n = 0
  let release: (r: unknown) => void = () => {}
  const held = new Promise((r) => { release = r })
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': (() => (n++ === 0 ? held : lanRefusal(['vpn.lan_subnets[0]']))) as never })
  open()
  await userEvent.type(await screen.findByLabelText(/WireGuard private key/), 'k-fake-private')
  await userEvent.type(screen.getByLabelText('LAN subnets'), ', 10.0.0.0/8')
  const form = screen.getByRole('form', { name: 'Shared VPN settings' })
  fireEvent.submit(form)
  fireEvent.submit(form) // a second submit while the first is in flight: the draft no longer holds the key
  expect(puts(f)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Save tunnel' })).toBeDisabled()
  release(lanRefusal(['vpn.lan_subnets[1]']))
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm and save' }))
  await waitFor(() => expect(puts(f)).toHaveLength(2))
  expect(puts(f)[1]).toMatchObject({ wireguard_private_key: 'k-fake-private', lan_subnets: ['192.168.1.0/24', '10.0.0.0/8'], acknowledge: ['vpn.lan_subnets'] })
})

test.each([
  ['a guardrail 409 with no LAN subnets in its detail', { code: 'guardrail_confirmation_required', message: 'the tunnel needs confirming', detail: { guardrails: [] } }],
  ['a guardrail 409 with no detail at all', { code: 'guardrail_confirmation_required', message: 'the tunnel needs confirming' }],
  ['a guardrail 409 whose lan_subnets is empty', { code: 'guardrail_confirmation_required', message: 'the tunnel needs confirming', detail: { lan_subnets: [] } }],
  ['another 409 that happens to carry lan_subnets', { code: 'conflict', message: 'the tunnel needs confirming', detail: { lan_subnets: ['vpn.lan_subnets[0]'] } }],
])('%s is the ordinary error, not a confirmation', async (_name, refusal) => {
  stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': res(refusal, 409) })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('the tunnel needs confirming')
  expect(screen.queryByRole('alertdialog')).toBeNull()
})

test('a LAN confirm that is refused again is shown as the error, not asked in a loop', async () => {
  const f = stubFetch({ 'GET /api/vpn': res(tunnel()), 'PUT /api/vpn': lanRefusal() })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Save tunnel' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm and save' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('a LAN subnet contains the StackHull network')
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(puts(f)).toHaveLength(2)
})

test('redeploy names the restart cost first, then follows the job', async () => {
  const ES = stubEventSource()
  let reads = 0
  const f = stubFetch({ 'GET /api/vpn': () => (reads++, res(tunnel())), 'POST /api/vpn/redeploy': res({ job_id: 12 }, 202) })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Redeploy shared VPN' }))
  expect(screen.getByRole('alertdialog', { name: 'Redeploy the shared VPN?' })).toHaveTextContent('2 apps restart')
  expect(sent(f, 'POST /api/vpn/redeploy')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm redeploy' }))
  expect(await screen.findByRole('log', { name: 'Log of job 12' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Redeploy shared VPN' })).toBeDisabled()
  ES.instances[0].emit({ type: 'status', status: 'succeeded' })
  await waitFor(() => expect(reads).toBe(2))
  expect(screen.getByRole('button', { name: 'Redeploy shared VPN' })).toBeEnabled()
})
