// a page chunk that fails to load (a tab left open across a self-update asks for a hashed file the new
// wheel no longer has). The two page modules below are mocked so that reading their export rejects the page's
// `lazy()` load with the browser's own wording; App.test.tsx covers the pages that do load.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest'
import { App } from './App'
import { AuthProvider } from './auth/AuthContext'
import { SystemInfoProvider } from './hooks/useSystemInfo'
import { res, stubFetch } from './test/helpers'

vi.mock('./pages/settings/Network', () => ({
  get Network(): never {
    throw new TypeError('Failed to fetch dynamically imported module: http://127.0.0.1/assets/Network-1a2b3c4d.js')
  },
}))
vi.mock('./pages/setup/Wizard', () => ({
  get Wizard(): never {
    throw new TypeError('error loading dynamically imported module: http://127.0.0.1/assets/Wizard-5e6f7a8b.js')
  },
}))

const reload = vi.fn()

// The page the second test navigates to is loaded once up front, so the click is not racing a cold module graph
// on a busy runner; the broken pages are mocked, so nothing here warms them.
beforeAll(async () => { await import('./pages/Dashboard') }, 60_000)

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  reload.mockClear()
  vi.stubGlobal('location', { ...window.location, reload })
  // React and the boundary both report a caught error through console.error.
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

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

const signedIn = {
  'GET /api/auth/setup': res({ setup_required: false }),
  'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
  'GET /api/apps?installed=true': res({ apps: [] }),
  'GET /api/jobs?status=running': res({ jobs: [] }),
}

const NOT_LOADED = 'This page could not be loaded.'

test('a page chunk that fails to load shows the Reload panel inside the shell, and Reload reloads once on click', async () => {
  stubFetch(signedIn)
  mount('/settings/network')
  expect(await screen.findByRole('heading', { name: NOT_LOADED }, { timeout: 10_000 })).toBeInTheDocument()
  // the boundary is above the Suspense and below the shell: the nav is still there, and the page is not blank
  expect(screen.getByRole('navigation', { name: 'StackHull main' })).toBeInTheDocument()
  expect(screen.queryByText('Loading page')).not.toBeInTheDocument()
  // no id, no stack, no message dump for this case, and nothing reloaded by itself
  expect(screen.queryByText(/Error id:/)).not.toBeInTheDocument()
  expect(screen.queryByText(/Failed to fetch dynamically/)).not.toBeInTheDocument()
  expect(reload).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }))
  expect(reload).toHaveBeenCalledTimes(1)
})

test('leaving the broken page resets the boundary: the next page loads', async () => {
  stubFetch(signedIn)
  mount('/settings/network')
  expect(await screen.findByRole('heading', { name: NOT_LOADED }, { timeout: 10_000 })).toBeInTheDocument()
  await userEvent.click(within(screen.getByRole('navigation', { name: 'StackHull main' })).getByRole('link', { name: 'Dashboard' }))
  expect(await screen.findByRole('heading', { name: 'Dashboard' }, { timeout: 10_000 })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: NOT_LOADED })).not.toBeInTheDocument()
})

test('the wizard, which sits outside the shell, shows the Reload panel too instead of a blank page', async () => {
  stubFetch({ 'GET /api/auth/setup': res({ setup_required: true }) })
  mount('/setup')
  expect(await screen.findByRole('heading', { name: NOT_LOADED }, { timeout: 10_000 })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument()
})
