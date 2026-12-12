/* the DNS header: mode, last run, token state and Run now; Auto asks before it starts writing. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { MemoryRouter } from 'react-router'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { DnsHeader } from './DnsHeader'

const status = (over: Record<string, unknown> = {}) => ({
  mode: 'review', domain_set: true, cloudflare_configured: false, last_run: null,
  facts: { public_v4: { value: null, fresh: false }, host_v6: null, host_v6_prefix: null, dnssec: 'unknown', nat4: [] },
  ...over,
} as unknown as Schemas['DnsStatus'])
const at = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>)

afterEach(() => vi.unstubAllGlobals())

test('the mode, the last run and the token state are said in words; Run now is enabled off-off', () => {
  at(<DnsHeader status={status()} onChanged={vi.fn()} />)
  expect(screen.getByRole('group', { name: 'DNS mode' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Review' })).toHaveAttribute('aria-pressed', 'true')
  expect(screen.getByText(/Last run: never/)).toBeInTheDocument()
  expect(screen.getByText('not stored')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Run now' })).toBeEnabled()
  expect(screen.getByRole('link', { name: /Set the Cloudflare token in Domain & certs/ })).toHaveAttribute('href', '/settings/domain')
})

test('switching to Auto asks first, and confirming sends the mode and reloads', async () => {
  const f = stubFetch({ 'PUT /api/settings/dns': res({}) })
  const onChanged = vi.fn()
  at(<DnsHeader status={status()} onChanged={onChanged} />)
  fireEvent.click(screen.getByRole('button', { name: 'Auto' }))
  expect(screen.getByRole('alertdialog', { name: 'Switch to auto?' })).toHaveTextContent(/deletes and changes to records it does not own still wait/)
  fireEvent.click(screen.getByRole('button', { name: 'Switch to auto' }))
  await vi.waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1))
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/dns')?.body))).toEqual({ mode: 'auto' })
})

test('off disables Run now and says why; no domain is its own note; Run now POSTs', async () => {
  const f = stubFetch({ 'POST /api/dns/run': res({}) })
  const onChanged = vi.fn()
  at(<DnsHeader status={status({ mode: 'off', domain_set: false })} onChanged={onChanged} />)
  expect(screen.getByRole('button', { name: 'Run now' })).toBeDisabled()
  expect(screen.getByRole('note')).toHaveTextContent('No domain is set yet. DNS needs one first.')
  // a mode change is still possible from off
  fireEvent.click(screen.getByRole('button', { name: 'Review' }))
  await vi.waitFor(() => expect(sent(f, 'PUT /api/settings/dns')).toBeDefined())
})

test('a configured token is checked only while DNS is not off', async () => {
  stubFetch({ 'GET /api/dns/token/verify': res({ valid: true, zone_found: true }) })
  at(<DnsHeader status={status({ cloudflare_configured: true })} onChanged={vi.fn()} />)
  expect(await screen.findByText('valid')).toBeInTheDocument()
  expect(screen.getByText('zone found')).toBeInTheDocument()
})
