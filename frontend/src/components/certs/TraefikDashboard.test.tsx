/* the opt-in Traefik dashboard needs a domain, saves its switch, and says what it exposes. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { MemoryRouter } from 'react-router'
import { res, sent, stubFetch } from '../../test/helpers'
import { TraefikDashboard } from './TraefikDashboard'

const edge = (over: Record<string, unknown> = {}) => ({
  domain: 'example.com', panel_host: 'cs', http_port: 80, traefik_dashboard: false, ...over,
})
const at = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>)

afterEach(() => vi.unstubAllGlobals())

test('without a domain the switch is disabled and the help says why', async () => {
  stubFetch({ 'GET /api/settings/edge': res({ values: edge({ domain: null }) }) })
  at(<TraefikDashboard />)
  await screen.findByLabelText('Traefik dashboard')
  expect(screen.getByRole('checkbox', { name: 'Traefik dashboard' })).toBeDisabled()
  expect(screen.getByText('Needs a domain: set one above first.')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'External routes' })).toHaveAttribute('href', '/settings/external-routes')
})

test('with a domain the switch saves its new value and describes the exposure and the restart', async () => {
  const f = stubFetch({ 'GET /api/settings/edge': res({ values: edge() }), 'PUT /api/settings/edge': res({}) })
  at(<TraefikDashboard />)
  const box = await screen.findByLabelText('Traefik dashboard')
  expect(box).toBeEnabled()
  expect(box).not.toBeChecked()
  expect(screen.getByText(/on https:\/\/traefik\.example\.com, behind the panel sign-in/)).toBeInTheDocument()
  expect(screen.getByText(/Turning it on or off restarts Traefik once\./)).toBeInTheDocument()

  fireEvent.click(box)
  await vi.waitFor(() => expect(box).toBeChecked())
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/edge')?.body))).toEqual({ traefik_dashboard: true })
})

test('a failed save is an alert and the switch keeps the saved value', async () => {
  stubFetch({
    'GET /api/settings/edge': res({ values: edge() }),
    'PUT /api/settings/edge': res({ code: 'internal', message: 'render failed' }, 500),
  })
  at(<TraefikDashboard />)
  const box = await screen.findByLabelText('Traefik dashboard')
  fireEvent.click(box)
  expect(await screen.findByRole('alert')).toHaveTextContent('render failed')
  expect(box).not.toBeChecked()
})
