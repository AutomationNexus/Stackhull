import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router'
import { afterEach, beforeAll, expect, test, vi } from 'vitest'
import { App } from './App'
import { AuthProvider } from './auth/AuthContext'
import { SystemInfoProvider } from './hooks/useSystemInfo'
import { res, stubFetch } from './test/helpers'

// The three pages these redirects land on are lazy chunks. Load them once up front so a redirect test is not
// racing a cold module graph (the first dynamic import of a page took over 5 s on a busy runner).
beforeAll(async () => {
  await Promise.all([import('./pages/Activity'), import('./pages/system/Connections'), import('./pages/system/Migration')])
}, 60_000)

afterEach(() => vi.unstubAllGlobals())

function Where() {
  const l = useLocation()
  return <p data-testid="where">{l.pathname + l.search + l.hash}</p>
}

function mount(route: string) {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <AuthProvider>
        <SystemInfoProvider>
          <App />
          <Where />
        </SystemInfoProvider>
      </AuthProvider>
    </MemoryRouter>,
  )
}

const signedIn = {
  'GET /api/auth/setup': res({ setup_required: false }),
  'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
}

test('/activity redirects to /audit, keeping the query string and hash, and shows the Audit log heading', async () => {
  stubFetch({
    ...signedIn,
    'GET /api/activity?action=app.stop&limit=100': res({ items: [], next_cursor: null }),
  })
  mount('/activity?action=app.stop#x')
  expect(await screen.findByRole('heading', { name: 'Audit log' }, { timeout: 5000 })).toBeInTheDocument()
  await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/audit?action=app.stop#x'), { timeout: 5000 })
})

test('/system/connections redirects to /links and shows the App links heading', async () => {
  stubFetch({ ...signedIn, 'GET /api/links': res([]) })
  mount('/system/connections')
  expect(await screen.findByRole('heading', { name: 'App links' }, { timeout: 5000 })).toBeInTheDocument()
  await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/links'), { timeout: 5000 })
})

test('/system/migration redirects to /system/v1-import, keeping the query string', async () => {
  stubFetch({
    ...signedIn,
    'GET /api/migrate/status': res({
      state: 'none', steps: [], apps: [], window: null, operator_precondition: [],
      kept_data: null, rollback: null, report_id: null,
    }),
  })
  mount('/system/migration?step=2')
  await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/system/v1-import?step=2'), { timeout: 5000 })
  expect(await screen.findByRole('heading', { name: 'v1 import' }, { timeout: 5000 })).toBeInTheDocument()
})

test('an old address visited signed out still starts at login', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'unauthorized', message: 'no' }, 401),
  })
  mount('/activity?action=app.stop')
  expect(await screen.findByRole('heading', { name: 'Sign in' }, { timeout: 5000 })).toBeInTheDocument()
  // the login `next` keeps the address as typed, so signing in lands on it and the redirect then forwards it
  expect(screen.getByTestId('where')).toHaveTextContent(`/login?next=${encodeURIComponent('/activity?action=app.stop')}`)
})
