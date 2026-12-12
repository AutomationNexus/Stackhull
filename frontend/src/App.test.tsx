import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import { App } from './App'
import { AuthProvider } from './auth/AuthContext'
import { SystemInfoProvider } from './hooks/useSystemInfo'
import { attentionDoc, manyItems } from './test/attention'
import { mapDoc } from './test/networkMap'
import { res, sent, stubFetch } from './test/helpers'

// The Storage page's chunk is held back until a test opens the gate, so the test that looks for the fallback sees it
// whatever the order the tests run in, however fast the machine is, and whether or not another test loaded the page.
const storageGate = vi.hoisted(() => {
  let open!: () => void
  const opened = new Promise<void>((resolve) => { open = resolve })
  return { opened, open }
})
vi.mock('./pages/settings/Storage', async (importOriginal) => {
  await storageGate.opened
  return importOriginal<typeof import('./pages/settings/Storage')>()
})

afterEach(() => vi.unstubAllGlobals())

const mount = (route: string) =>
  render(
    <MemoryRouter initialEntries={[route]}>
      <AuthProvider>
        <SystemInfoProvider>
          <App />
        </SystemInfoProvider>
      </AuthProvider>
    </MemoryRouter>,
  )

const dashboard = {
  'GET /api/apps?installed=true': res({ apps: [] }),
  'GET /api/jobs?status=running': res({ jobs: [] }),
}

test('a signed-in visitor gets the shell with the nav, and can log out', async () => {
  document.cookie = 'cs_csrf=tok'
  const f = stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    'POST /api/auth/logout': res(undefined, 204),
    ...dashboard,
  })
  mount('/')
  const nav = await screen.findByRole('navigation', { name: 'StackHull main' })
  expect(nav).toHaveTextContent('Dashboard')
  expect(nav).toHaveTextContent('Store')
  await userEvent.click(screen.getByRole('button', { name: 'Log out' }))
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/auth/logout')?.headers['X-CSRF-Token']).toBe('tok')
})

test('without a session the visitor lands on login with next', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'unauthorized', message: 'no' }, 401),
  })
  mount('/store')
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
})

// the attention poller lives in the signed-in shell, so the pages outside it send nothing for it.
test('the login page never asks for the attention list', async () => {
  const f = stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'unauthorized', message: 'no' }, 401),
  })
  mount('/login')
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  expect(f.mock.calls.some((c) => c[0] === '/api/system/attention')).toBe(false)
})

test('/attention is a routed page inside the shell and shares the sidebar badge', async () => {
  document.cookie = 'cs_csrf=tok'
  const f = stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    'GET /api/system/attention': res(attentionDoc(manyItems(2, 'critical'))),
  })
  mount('/attention')
  expect(await screen.findByRole('heading', { level: 1, name: 'Needs attention' }, { timeout: 10_000 })).toBeInTheDocument()
  expect(await screen.findByRole('link', { name: 'Needs attention, 2 need attention' })).toHaveAttribute('aria-current', 'page')
  expect(screen.getByText('critical item 2')).toBeInTheDocument()
  // the page, the badge and the (absent) panel are one reader: one request
  expect(f.mock.calls.filter((c) => c[0] === '/api/system/attention')).toHaveLength(1)
})

// the network map is a routed page under Networking, inside the shell.
test('/network/map renders the Network map page inside the shell', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    'GET /api/network/map': res(mapDoc()),
  })
  mount('/network/map')
  // The route is a lazy chunk; on a loaded full run its first paint can pass `findBy*`'s 1s default, so wait longer
  // without a timeout-shaped selector (the selector contract keys roles by their props, and a timeout is not one).
  await waitFor(
    () => expect(screen.getByRole('heading', { level: 1, name: 'Network map' })).toBeInTheDocument(),
    { timeout: 10_000 },
  )
  await waitFor(
    () => expect(screen.getByRole('region', { name: 'Network segmentation' })).toBeInTheDocument(),
    { timeout: 10_000 },
  )
  expect(screen.getByRole('navigation', { name: 'StackHull main' })).toHaveTextContent('Network map')
})

test('before setup every route goes to the wizard path', async () => {
  stubFetch({ 'GET /api/auth/setup': res({ setup_required: true }) })
  mount('/')
  expect(await screen.findByRole('heading', { name: 'Set up StackHull' }, { timeout: 10_000 })).toBeInTheDocument()
})

// Every routed page is a lazy chunk behind a Suspense fallback that sits below the shell.
test('a routed page loads behind the fallback, inside the shell, then shows its heading', async () => {
  document.cookie = 'cs_csrf=tok'
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    ...dashboard,
    'GET /api/settings/paths': res({
      values: { config_root: '/srv/cs/config', data_root: '/srv/cs/data', backup_target: null }, read_only: [], read_only_reasons: {},
    }),
    'GET /api/settings/media': res({
      values: { puid: 911, pgid: 911, umask: '002', categories: [], libraries: [] }, read_only: [], read_only_reasons: {},
    }),
  })
  mount('/settings/storage')
  expect(await screen.findByText('Loading page')).toBeInTheDocument()
  // the shell is already up while the page chunk loads
  expect(await screen.findByRole('navigation', { name: 'StackHull main' })).toBeInTheDocument()
  expect(screen.getByText('Loading page')).toBeInTheDocument()
  storageGate.open()
  expect(await screen.findByRole('heading', { name: 'Storage' }, { timeout: 10_000 })).toBeInTheDocument()
  expect(screen.queryByText('Loading page')).not.toBeInTheDocument()
})

test('the tab title names the page and the product, on login and in the shell', async () => {
  document.cookie = 'cs_csrf=tok'
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    'GET /api/system/attention': res(attentionDoc([])),
  })
  document.title = '' // no leftover title can satisfy the assertion below
  const view = mount('/attention')
  expect(await screen.findByRole('heading', { name: 'Needs attention' })).toBeInTheDocument()
  await waitFor(() => expect(document.title).toBe('Needs attention - StackHull'), { timeout: 10_000 })
  view.unmount()

  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'unauthorized', message: 'no' }, 401),
  })
  document.title = ''
  mount('/')
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  await waitFor(() => expect(document.title).toBe('Sign in - StackHull'), { timeout: 10_000 })
})

// A signed-in visitor who mistypes an address keeps the shell: the nav is there to get back, and the page needs
// no lazy chunk, so there is no loading fallback either.
test.each(['/no-such-page', '/settings/no-such-tab'])('a signed-in visitor at %s gets "Page not found" inside the shell', async (path) => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    ...dashboard,
  })
  document.title = ''
  mount(path)
  expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeInTheDocument()
  expect(screen.getByRole('navigation', { name: 'StackHull main' })).toHaveTextContent('Dashboard')
  expect(screen.getByRole('main')).toContainElement(screen.getByRole('heading', { name: 'Page not found' }))
  expect(screen.getAllByRole('main')).toHaveLength(1)
  expect(screen.getByRole('link', { name: 'Go to the dashboard' })).toHaveAttribute('href', '/')
  expect(screen.queryByText('Loading page')).not.toBeInTheDocument()
  await waitFor(() => expect(document.title).toBe('Page not found - StackHull'), { timeout: 10_000 })
})

// ...and one who is not signed in meets the same gate as on any other address, instead of a page that
// answers without checking who is asking.
test('an unknown path sends a visitor without a session to sign in', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'unauthorized', message: 'no' }, 401),
  })
  mount('/no-such-page')
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Page not found' })).not.toBeInTheDocument()
})

test('a 401 from any call returns to login', async () => {
  let session = 0
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': () =>
      session++ ? res({ code: 'unauthorized', message: 'expired' }, 401) : res({ username: 'admin', reauth_valid_until: null }),
    'GET /api/apps?installed=true': res({ code: 'unauthorized', message: 'expired' }, 401),
    'GET /api/jobs?status=running': res({ jobs: [] }),
  })
  mount('/')
  await waitFor(() => expect(screen.getByRole('heading', { name: 'Sign in' })).toBeInTheDocument(), { timeout: 5000 })
})
