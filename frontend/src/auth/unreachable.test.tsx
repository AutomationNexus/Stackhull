import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import { App } from '../App'
import { SystemInfoProvider } from '../hooks/useSystemInfo'
import { res, stubFetch } from '../test/helpers'
import { AuthProvider } from './AuthContext'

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

const down = () => {
  throw new TypeError('Failed to fetch')
}

test('a network failure on load shows the server as unreachable, with Retry, not the login form', async () => {
  stubFetch({ 'GET /api/auth/setup': down })
  mount('/store')
  expect(await screen.findByRole('heading', { name: 'Cannot reach the server' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled()
  expect(screen.queryByRole('heading', { name: 'Sign in' })).not.toBeInTheDocument()
})

test('a gateway error is the server being unreachable, not a signed-out session', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'internal', message: 'bad gateway' }, 502),
  })
  mount('/')
  expect(await screen.findByRole('heading', { name: 'Cannot reach the server' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Sign in' })).not.toBeInTheDocument()
})

test('Retry asks again and opens the shell once the server answers', async () => {
  let up = false
  stubFetch({
    'GET /api/auth/setup': () => (up ? res({ setup_required: false }) : down()),
    'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null }),
    'GET /api/apps?installed=true': res({ apps: [] }),
    'GET /api/jobs?status=running': res({ jobs: [] }),
  })
  mount('/')
  await userEvent.click(await screen.findByRole('button', { name: 'Retry' }))
  // still down: the state stays, and says so
  expect(await screen.findByText('Still no answer from the server.')).toBeInTheDocument()
  up = true
  await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByRole('navigation', { name: 'StackHull main' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Cannot reach the server' })).not.toBeInTheDocument()
})

test('a 500 on the session probe shows the server error, with its id, not the unreachable page', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'internal', message: 'the database is locked', detail: { error_id: 'abcdef123456' } }, 500),
  })
  mount('/')
  expect(await screen.findByRole('heading', { name: 'The server answered with an error' })).toBeInTheDocument()
  expect(screen.getByRole('alert')).toHaveTextContent('the database is locked (Error id: abcdef123456)')
  expect(screen.queryByRole('heading', { name: 'Cannot reach the server' })).not.toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Sign in' })).not.toBeInTheDocument()
})

test('a 500 on the setup probe shows the server error too', async () => {
  stubFetch({ 'GET /api/auth/setup': res({ code: 'internal', message: 'setup failed' }, 500) })
  mount('/')
  expect(await screen.findByRole('heading', { name: 'The server answered with an error' })).toBeInTheDocument()
  expect(screen.getByRole('alert')).toHaveTextContent('setup failed')
  expect(screen.queryByRole('heading', { name: 'Cannot reach the server' })).not.toBeInTheDocument()
})

test('a genuine 401 on the session probe is still a signed-out visitor', async () => {
  stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ code: 'unauthorized', message: 'no' }, 401),
  })
  mount('/store')
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Cannot reach the server' })).not.toBeInTheDocument()
})

test('the login route says unreachable too while the server does not answer', async () => {
  stubFetch({ 'GET /api/auth/setup': down })
  mount('/login')
  expect(await screen.findByRole('heading', { name: 'Cannot reach the server' })).toBeInTheDocument()
  expect(screen.queryByLabelText('Password')).not.toBeInTheDocument()
})

test('the setup wizard says the server is unreachable instead of staying on its loading line', async () => {
  stubFetch({ 'GET /api/auth/setup': down })
  mount('/setup')
  // the wizard is its own lazy chunk; a cold module graph on a busy runner can take a few seconds
  expect(await screen.findByRole('heading', { name: 'Cannot reach the server' }, { timeout: 10_000 })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled()
  expect(screen.queryByText('Loading...')).not.toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Set up StackHull' })).not.toBeInTheDocument()
})
