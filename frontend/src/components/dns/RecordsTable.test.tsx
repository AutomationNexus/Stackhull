/* the plan's records: status words, owner labels and family badges, the two filters, and the empty
   answer. A fresh preview reads Cloudflare only on request and is refused while DNS is off. */
import { fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../test/helpers'
import { RecordsTable } from './RecordsTable'

const record = (over: Record<string, unknown> = {}) => ({
  name: 'www', type: 'A', content: '203.0.113.5', owner: 'cs', source: 'stack', ...over,
})
const item = (over: Record<string, unknown> = {}) => ({
  id: 'i1', action: 'create', class: 'review', reason: 'new', live_id: null, record: record(), ...over,
})
const plan = (over: Record<string, unknown> = {}) => ({
  fresh: false, at: '10:00', counts: { kept: 3 }, notes: [], items: [item()], ...over,
})

afterEach(() => vi.unstubAllGlobals())

test('the last plan says when it ran, the row has its status and owner, and a kept count is said', async () => {
  stubFetch({ 'GET /api/dns/plan': res(plan()) })
  render(<RecordsTable />)
  expect(await screen.findByRole('table', { name: 'DNS records' })).toHaveTextContent('www')
  expect(screen.getByRole('table', { name: 'DNS records' })).toHaveTextContent('waits for review')
  expect(screen.getByText(/The last run's plan, 10:00\. 3 records are in sync\./)).toBeInTheDocument()
  const table = screen.getByRole('table', { name: 'DNS records' })
  expect(within(table).getByText('StackHull')).toBeInTheDocument()
  expect(within(table).getByText('v4')).toBeInTheDocument()
})

test('the records table wrapper is a named, focusable scroll region', async () => {
  stubFetch({ 'GET /api/dns/plan': res(plan()) })
  render(<RecordsTable />)
  const region = await screen.findByRole('region', { name: 'DNS records' })
  expect(region).toHaveClass('table-wrap')
  expect(region).toHaveAttribute('tabindex', '0')
})

test('the plan says whether each record is proxied', async () => {
  const items = [
    item({ id: 'i1', proxied: true }),
    item({ id: 'i2', proxied: false, record: record({ name: 'mail', type: 'MX', content: 'mx.example.com' }) }),
    item({ id: 'i3', proxied: null, record: record({ name: '_sip._tcp', type: 'SRV', content: '10 5 5060 sip' }) }),
  ]
  stubFetch({ 'GET /api/dns/plan': res(plan({ items })) })
  render(<RecordsTable />)
  const table = await screen.findByRole('table', { name: 'DNS records' })
  expect(within(table).getByText('proxied')).toBeInTheDocument()
  expect(within(table).getByText('DNS only')).toBeInTheDocument()
  expect(within(table).getAllByText('-')).toHaveLength(1)
})

test('the status filter hides rows and the empty answer is in words', async () => {
  stubFetch({ 'GET /api/dns/plan': res(plan()) })
  render(<RecordsTable />)
  await screen.findByRole('table', { name: 'DNS records' })
  fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'in sync' } })
  expect(screen.getByText('No records to change.')).toBeInTheDocument()
  expect(screen.queryByRole('table', { name: 'DNS records' })).toBeNull()
})

test('a fresh preview asks with fresh=true, and is disabled while DNS is off', async () => {
  const f = stubFetch({
    'GET /api/dns/plan': res(plan()),
    'GET /api/dns/plan?fresh=true': res(plan({ fresh: true, at: null, items: [], counts: {} })),
  })
  const view = render(<RecordsTable />)
  await screen.findByRole('table', { name: 'DNS records' })
  fireEvent.click(screen.getByRole('button', { name: 'Preview fresh plan' }))
  expect(await screen.findByText('A fresh preview (nothing was written).')).toBeInTheDocument()
  expect(f.mock.calls.filter((c) => c[0] === '/api/dns/plan?fresh=true')).toHaveLength(1)

  view.unmount()
  stubFetch({})
  render(<RecordsTable off />)
  expect(screen.getByRole('button', { name: 'Preview fresh plan' })).toBeDisabled()
})
