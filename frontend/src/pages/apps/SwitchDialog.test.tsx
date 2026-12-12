import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { configureClient } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { SwitchDialog } from './SwitchDialog'

beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => {
  vi.unstubAllGlobals()
  configureClient({ onUnauthorized: () => {}, requestReauth: async () => false })
})

const preview = (hash: string, over: Record<string, unknown> = {}) => ({
  from_app: 'betterdesk', to_app: 'rustdesk', group: 'remote-desktop', title: 'remote-desktop server',
  carries: ['the server key'], drops: ['the address book'],
  files: [{ src: 'id_ed25519', dst: 'id_ed25519', kind: 'file', required: true, present: true }],
  ports: { released: ['21115/tcp'], new: ['21116/udp'], shared: ['21117/tcp'] },
  forwards: { new: [{ port: 21116, proto: 'udp' }], no_longer_needed: [{ port: 21115, proto: 'tcp' }] },
  dns: { group_name: { name: 'desk.example.com' }, names_added: ['rustdesk.example.com'], names_dropped: [],
    aliases_added: ['betterdesk.example.com'], aliases_kept: [] },
  relinks: [{ consumer: 'homepage', capability: 'desk', to_provides: 'rustdesk' }],
  keep_days: 7, preview_hash: hash, warnings: ['clients must re-pair'],
  rollback_note: 'Data created on rustdesk during the window is lost.', ...over,
})

const show = (onStarted = vi.fn()) =>
  render(<SwitchDialog to="rustdesk" from="betterdesk" toName="RustDesk" fromName="BetterDesk" onClose={vi.fn()} onStarted={onStarted} />)

test('renders the preview with carries, drops, ports, DNS, relinks and the data-loss text', async () => {
  const f = stubFetch({ 'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': res(preview('h1')) })
  show()
  expect(await screen.findByText('the server key')).toBeInTheDocument()
  expect(screen.getByText('the address book')).toBeInTheDocument()
  expect(screen.getByText('21116/udp new')).toBeInTheDocument()
  expect(screen.getByText('Group name desk.example.com')).toBeInTheDocument()
  expect(screen.getByText('homepage uses desk from rustdesk')).toBeInTheDocument()
  expect(screen.getByText('clients must re-pair')).toBeInTheDocument()
  expect(screen.getByText('Data created on rustdesk during the window is lost.')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/rustdesk/switch')).toBeUndefined()
})

test('confirm posts the hash and keep days and reports the job', async () => {
  const onStarted = vi.fn()
  const f = stubFetch({
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': res(preview('h1')),
    'POST /api/apps/rustdesk/switch': res({ job_id: 5 }, 202),
  })
  show(onStarted)
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm switch' }))
  await vi.waitFor(() => expect(onStarted).toHaveBeenCalledWith(5))
  expect(JSON.parse(sent(f, 'POST /api/apps/rustdesk/switch')?.body as string))
    .toEqual({ from: 'betterdesk', keep_days: 7, preview_hash: 'h1' })
})

test('a stale preview is reloaded and the new hash is the one confirmed next', async () => {
  let reads = 0
  const posts: string[] = []
  stubFetch({
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': () => res(preview(++reads === 1 ? 'old' : 'new')),
    'POST /api/apps/rustdesk/switch': (init) => {
      posts.push(JSON.parse(init.body as string).preview_hash)
      return posts.length === 1 ? res({ code: 'preview_stale', message: 'preview changed' }, 409) : res({ job_id: 6 }, 202)
    },
  })
  const onStarted = vi.fn()
  show(onStarted)
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm switch' }))
  expect(await screen.findByRole('status')).toHaveTextContent('reloaded')
  await vi.waitFor(() => expect(reads).toBe(2))
  await screen.findByText('the server key')
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm switch' }))
  await vi.waitFor(() => expect(onStarted).toHaveBeenCalledWith(6))
  expect(posts).toEqual(['old', 'new'])
})

test('a changed keep-days value reloads the preview with it', async () => {
  const f = stubFetch({
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': res(preview('h1')),
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=3': res(preview('h3', { keep_days: 3 })),
  })
  show()
  await screen.findByText('the server key')
  const days = screen.getByLabelText('Keep the old app for (days)')
  await userEvent.clear(days)
  await userEvent.type(days, '3')
  expect(await screen.findByText(/parked for 3 days/)).toBeInTheDocument()
  expect(f.mock.calls.some((c) => String(c[0]).endsWith('keep_days=3'))).toBe(true)
})

test('the confirm needs a re-auth: it asks, then retries once', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  let posts = 0
  stubFetch({
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': res(preview('h1')),
    'POST /api/apps/rustdesk/switch': () =>
      ++posts === 1 ? res({ code: 'reauth_required', message: 'confirm your password' }, 403) : res({ job_id: 8 }, 202),
  })
  const onStarted = vi.fn()
  show(onStarted)
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm switch' }))
  await vi.waitFor(() => expect(onStarted).toHaveBeenCalledWith(8))
  expect(requestReauth).toHaveBeenCalledTimes(1)
})

// -- the target is a new install, so a risky placement of it needs an acknowledgement ------------------------

test('a 422 for the target risk is shown, and only the next confirm, with it in view, acknowledges it', async () => {
  const sentence = 'RustDesk has no login of its own, and a LAN port skips the StackHull sign-in: anyone on your network can open it.'
  const bodies: Record<string, unknown>[] = []
  stubFetch({
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': res(preview('h1')),
    'POST /api/apps/rustdesk/switch': (init) => {
      bodies.push(JSON.parse(init.body as string))
      return bodies.length === 1
        ? res({
          code: 'validation_error', message: `Acknowledge the risk first. ${sentence}`,
          detail: { apps: ['rustdesk'], risks: { rustdesk: ['no_login'] }, messages: { rustdesk: { no_login: sentence } } },
        }, 422)
        : res({ job_id: 7 }, 202)
    },
  })
  const onStarted = vi.fn()
  show(onStarted)
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm switch' }))
  expect(await screen.findByText(sentence)).toHaveAttribute('role', 'status')
  expect(screen.getByText('Confirming the switch accepts the warning above.')).toBeInTheDocument()
  expect(screen.queryByRole('alert')).toBeNull() // the sentence is the warning, not a bare error
  expect(onStarted).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm switch' }))
  await vi.waitFor(() => expect(onStarted).toHaveBeenCalledWith(7))
  expect(bodies).toEqual([
    { from: 'betterdesk', keep_days: 7, preview_hash: 'h1' }, // never an acknowledgement nobody saw
    { from: 'betterdesk', keep_days: 7, preview_hash: 'h1', acknowledge: ['rustdesk'] },
  ])
})

test('any other 422 stays an error and does not turn into an acknowledgement', async () => {
  const bodies: Record<string, unknown>[] = []
  stubFetch({
    'GET /api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7': res(preview('h1')),
    'POST /api/apps/rustdesk/switch': (init) => {
      bodies.push(JSON.parse(init.body as string))
      return res({ code: 'validation_error', message: 'rustdesk is held', detail: { apps: ['rustdesk'] } }, 422)
    },
  })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Confirm switch' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('rustdesk is held')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm switch' }))
  await vi.waitFor(() => expect(bodies).toHaveLength(2))
  expect(bodies.every((b) => !('acknowledge' in b))).toBe(true)
})
