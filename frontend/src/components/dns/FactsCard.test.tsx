/* the facts the desired records are built from, including staleness and the IPv4 proofs per port. */
import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { FactsCard } from './FactsCard'

const status = (over: Record<string, unknown> = {}) => ({
  facts: {
    public_v4: { value: '203.0.113.5', fresh: true, at: null },
    host_v6: '2001:db8::1', host_v6_prefix: '2001:db8::/64', dnssec: 'active',
    nat4: [{ port: 80, proto: 'tcp', state: 'ok' }, { port: 443, proto: 'tcp', state: 'no' }],
    ...over,
  },
} as unknown as Schemas['DnsStatus'])

test('the facts are named with their values, and each IPv4 proof has its own word', () => {
  render(<FactsCard status={status()} />)
  expect(screen.getByRole('region', { name: 'Facts' })).toBeInTheDocument()
  expect(screen.getByText('203.0.113.5')).toBeInTheDocument()
  expect(screen.getByText('fresh')).toBeInTheDocument()
  expect(screen.getByText('2001:db8::1')).toBeInTheDocument()
  expect(screen.getByText('2001:db8::/64')).toBeInTheDocument()
  expect(screen.getByText('active')).toBeInTheDocument()
  expect(screen.getByText('80/tcp ok')).toBeInTheDocument()
  expect(screen.getByText('443/tcp no')).toBeInTheDocument()
})

test('a stale address carries when it was seen, and missing facts say unknown or none', () => {
  render(<FactsCard status={status({
    public_v4: { value: '203.0.113.5', fresh: false, at: '10:00' }, host_v6: null, host_v6_prefix: null, dnssec: 'inactive', nat4: [],
  })} />)
  expect(screen.getByText('stale, seen 10:00')).toBeInTheDocument()
  expect(screen.getAllByText('none')).toHaveLength(2)
  expect(screen.getByText('no ports')).toBeInTheDocument()
  expect(screen.getByText('inactive')).toBeInTheDocument()
})
