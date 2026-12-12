/* the network table: kind and subnet words with a "not recorded" fallback, home and visitor apps as
   links, and a host line that flags the wildcard bind per family. */
import { render, screen, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import type { MapHost, MapNetwork } from './model'
import { NetworksTable } from './NetworksTable'

const at = (ui: ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>)
const host = (over: Partial<MapHost> = {}) => ({ publish_ip_v4: null, publish_ip_v6: null, ...over } as unknown as MapHost)

test('no networks points at the setup checklist; the host line still says where apps publish', () => {
  at(<NetworksTable networks={[]} host={host()} />)
  expect(screen.getByText(/No networks are set up yet\./)).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Setup checklist' })).toHaveAttribute('href', '/')
  expect(screen.getByText(/Published on every interface/)).toBeInTheDocument()
  expect(screen.getByText('Warning')).toBeInTheDocument()
  expect(screen.queryByRole('table')).toBeNull()
})

test('a network names its kind, both subnets and who is at home or visiting', () => {
  const networks = [{
    name: 'media', kind: 'stack', v4_subnet: '172.30.0.0/16', v6_subnet: null,
    home_apps: ['plex'], visitors: ['sonarr'],
  }] as unknown as MapNetwork[]
  at(<NetworksTable networks={networks} host={host({ publish_ip_v4: '192.168.1.5', publish_ip_v6: '2001:db8::10' })} />)
  const table = screen.getByRole('table')
  expect(table).toHaveTextContent('media')
  expect(table).toHaveTextContent('stack')
  expect(table).toHaveTextContent('IPv4 172.30.0.0/16')
  expect(table).toHaveTextContent('IPv6 not recorded')
  expect(within(table).getByRole('link', { name: 'plex' })).toHaveAttribute('href', '/apps/plex')
  expect(within(table).getByRole('link', { name: 'sonarr' })).toHaveAttribute('href', '/apps/sonarr')
  expect(screen.getByText(/Published on IPv4 192.168.1.5, IPv6 2001:db8::10/)).toBeInTheDocument()
  expect(screen.queryByText('Warning')).toBeNull()
})

test('one family with no address is the wildcard bind for that family', () => {
  at(<NetworksTable networks={[]} host={host({ publish_ip_v4: '192.168.1.5' })} />)
  expect(screen.getByText(/Published on IPv4 192.168.1.5, IPv6 on every interface/)).toBeInTheDocument()
  expect(screen.getByText('Warning')).toBeInTheDocument()
})
