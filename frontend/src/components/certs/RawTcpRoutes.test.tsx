/* The opt-in raw TCP routes need a domain, save their switch, and say what the route bypasses. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { MemoryRouter } from 'react-router'
import { res, sent, stubFetch } from '../../test/helpers'
import { RawTcpRoutes } from './RawTcpRoutes'

const edge = (over: Record<string, unknown> = {}) => ({
  domain: 'example.com', panel_host: 'cs', http_port: 80, raw_tcp: false, ...over,
})
const at = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>)

afterEach(() => vi.unstubAllGlobals())

test('without a domain the switch is disabled while raw routes are off', async () => {
  stubFetch({ 'GET /api/settings/edge': res({ values: edge({ domain: null }) }) })
  at(<RawTcpRoutes />)
  await screen.findByLabelText('Raw TCP routes')
  expect(screen.getByRole('checkbox', { name: 'Raw TCP routes' })).toBeDisabled()
  expect(screen.getByText('Needs a domain: set one above first.')).toBeInTheDocument()
})

test('without a domain a switch that is on can still be turned off', async () => {
  const f = stubFetch({
    'GET /api/settings/edge': res({ values: edge({ domain: null, raw_tcp: true }) }),
    'PUT /api/settings/edge': res({}),
  })
  at(<RawTcpRoutes />)
  const box = await screen.findByLabelText('Raw TCP routes')
  expect(box).toBeEnabled()
  expect(box).toBeChecked()
  fireEvent.click(box)
  await vi.waitFor(() => expect(box).not.toBeChecked())
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/edge')?.body))).toEqual({ raw_tcp: false })
})

test('with a domain the switch saves its new value and says what it bypasses', async () => {
  const f = stubFetch({ 'GET /api/settings/edge': res({ values: edge() }), 'PUT /api/settings/edge': res({}) })
  at(<RawTcpRoutes />)
  const box = await screen.findByLabelText('Raw TCP routes')
  expect(box).toBeEnabled()
  expect(box).not.toBeChecked()
  expect(screen.getByText(/no StackHull sign-in and StackHull does not terminate TLS/)).toBeInTheDocument()
  expect(screen.getByText(/Forward those ports at your router/)).toBeInTheDocument()
  expect(screen.getByText(/restarts Traefik once; apps are not redeployed/)).toBeInTheDocument()

  fireEvent.click(box)
  await vi.waitFor(() => expect(box).toBeChecked())
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/edge')?.body))).toEqual({ raw_tcp: true })
})

test('a failed save is an alert and the switch keeps the saved value', async () => {
  stubFetch({
    'GET /api/settings/edge': res({ values: edge() }),
    'PUT /api/settings/edge': res({ code: 'internal', message: 'render failed' }, 500),
  })
  at(<RawTcpRoutes />)
  const box = await screen.findByLabelText('Raw TCP routes')
  fireEvent.click(box)
  expect(await screen.findByRole('alert')).toHaveTextContent('render failed')
  expect(box).not.toBeChecked()
})
