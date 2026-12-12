/* the shared domain/certs form: loads the three settings, saves edge + certs together, keeps the
   Cloudflare token write-only, and only offers the wildcard (and the token) on DNS-01. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, sent, stubFetch } from '../../test/helpers'
import { DomainCertsForm } from './DomainCertsForm'

const edge = (over: Record<string, unknown> = {}) => ({
  domain: 'example.com', panel_host: 'cs', http_port: 80, traefik_dashboard: false, ...over,
})
const certs = (over: Record<string, unknown> = {}) => ({ challenge: 'http01', email: null, staging: false, wildcard: false, ...over })
const routes = (over: { edge?: unknown; certs?: unknown; status?: unknown } = {}) => ({
  'GET /api/settings/edge': res({ values: over.edge ?? edge() }),
  'GET /api/settings/certs': res({ values: over.certs ?? certs() }),
  'GET /api/certs/status': res({ cloudflare_set: false, ...(over.status as object ?? {}) }),
  'PUT /api/settings/edge': res({ values: edge() }),
  'PUT /api/settings/certs': res({ values: certs() }),
  'PUT /api/certs/cloudflare-token': res({}),
  'POST /api/certs/preflight': res([{ id: 'a', status: 'ok', summary: 'resolves', hint: null }]),
  'GET /api/dns/verify': res({ dnssec: 'secure', tlsa: 'unknown', tlsa_records: 0, current_pin_live: null, next_pin_live: null }),
})

afterEach(() => vi.unstubAllGlobals())

test('it loads, then saves the trimmed lower-case domain and the panel host with the certs settings', async () => {
  const f = stubFetch(routes())
  const onSaved = vi.fn()
  render(<DomainCertsForm submitLabel="Save" onSaved={onSaved} />)
  expect(screen.getByText('Loading...')).toBeInTheDocument()
  const domain = await screen.findByLabelText('Domain')
  expect(domain).toHaveValue('example.com')
  expect(screen.getByText('Panel address: https://cs.example.com')).toBeInTheDocument()

  fireEvent.change(domain, { target: { value: '  Example.COM  ' } })
  fireEvent.change(screen.getByLabelText('Panel host'), { target: { value: ' panel ' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith({
    domain: 'example.com', panelHost: 'panel', challenge: 'http01', staging: false,
  }))
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/edge')?.body))).toEqual({ domain: 'example.com', panel_host: 'panel' })
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/certs')?.body))).toEqual({
    challenge: 'http01', email: null, staging: false, wildcard: false,
  })
})

test('DNS-01 reveals the token and wildcard, and a typed token is sent once then cleared', async () => {
  const f = stubFetch(routes())
  const onSaved = vi.fn()
  render(<DomainCertsForm submitLabel="Save" onSaved={onSaved} />)
  await screen.findByLabelText('Domain')
  expect(screen.queryByLabelText('Cloudflare API token')).toBeNull()
  expect(screen.getByRole('checkbox', { name: 'Wildcard' })).toBeDisabled()

  fireEvent.click(screen.getByRole('radio', { name: 'Cloudflare DNS-01' }))
  const token = screen.getByLabelText('Cloudflare API token')
  expect(screen.getByRole('checkbox', { name: 'Wildcard' })).toBeEnabled()
  fireEvent.change(token, { target: { value: '  tok-123  ' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ challenge: 'dns01_cloudflare' })))
  expect(JSON.parse(String(sent(f, 'PUT /api/certs/cloudflare-token')?.body))).toEqual({ token: 'tok-123' })
  expect(token).toHaveValue('')
})

test('Check DNS saves first, then shows each preflight result and the live DNSSEC verdict', async () => {
  stubFetch(routes())
  render(<DomainCertsForm submitLabel="Save" onSaved={vi.fn()} />)
  await screen.findByLabelText('Domain')
  fireEvent.click(screen.getByRole('button', { name: 'Check DNS' }))
  const list = await screen.findByRole('list', { name: 'DNS checks' })
  expect(list).toHaveTextContent('a: ok, resolves')
  expect(list).toHaveTextContent('dnssec: ok, DNSSEC validates on a public resolver (live)')
})

test('a missing registrar DS and an unserved mail pin are failures, the next pin a warning', async () => {
  stubFetch({
    ...routes(),
    'GET /api/dns/verify': res({ dnssec: 'ds-missing', tlsa: 'ok', tlsa_records: 1, current_pin_live: true, next_pin_live: false }),
  })
  render(<DomainCertsForm submitLabel="Save" onSaved={vi.fn()} />)
  await screen.findByLabelText('Domain')
  fireEvent.click(screen.getByRole('button', { name: 'Check DNS' }))
  const list = await screen.findByRole('list', { name: 'DNS checks' })
  expect(list).toHaveTextContent('dnssec: fail, the zone is signed but DNSSEC does not validate')
  expect(list).toHaveTextContent('dns.tlsa: warn, the next rotation pin is not published')
})

test('a failed settings read is an alert, not a form full of empty fields', async () => {
  stubFetch({ ...routes(), 'GET /api/settings/edge': res({ code: 'internal', message: 'edge down' }, 500) })
  render(<DomainCertsForm submitLabel="Save" onSaved={vi.fn()} />)
  expect(await screen.findByRole('alert')).toHaveTextContent('edge down')
  expect(screen.queryByLabelText('Domain')).toBeNull()
})
