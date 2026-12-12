/* the shared VPN panel: an undeployed, unused VPN is one sentence; otherwise its facts, members as
   links, and a flag never printed as a null. */
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import type { MapVpn } from './model'
import { VpnPanel } from './VpnPanel'

const at = (ui: ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>)
const vpn = (over: Partial<MapVpn> = {}) => ({
  deployed: false, members: [], deployed_members: [], networks: [], port_forwarding: null, ...over,
} as unknown as MapVpn)

test('not deployed and no members is one sentence and a link', () => {
  at(<VpnPanel vpn={vpn()} />)
  expect(screen.getByRole('region', { name: 'Shared VPN' })).toHaveTextContent('The shared VPN is not deployed and no app uses it.')
  expect(screen.getByRole('link', { name: 'Shared VPN settings' })).toHaveAttribute('href', '/settings/vpn')
})

test('a deployed VPN prints its facts, members as links and its networks', () => {
  at(<VpnPanel vpn={vpn({
    deployed: true, members: ['plex', 'a/b'], deployed_members: ['plex'],
    networks: ['media', 'main'], port_forwarding: true,
  })} />)
  const facts = screen.getByRole('region', { name: 'Shared VPN' })
  expect(facts).toHaveTextContent('yes')
  expect(screen.getAllByRole('link', { name: 'plex' })).toHaveLength(2) // a member and a deployed member
  expect(screen.getAllByRole('link', { name: 'plex' })[0]).toHaveAttribute('href', '/apps/plex')
  expect(screen.getByRole('link', { name: 'a/b' })).toHaveAttribute('href', '/apps/a%2Fb')
  expect(facts).toHaveTextContent('media, main')
  expect(facts).toHaveTextContent(/Port forwarding\s*on/)
})

test('an unused flag reads "not reported", and no networks reads "none"', () => {
  at(<VpnPanel vpn={vpn({ members: ['plex'] })} />)
  expect(screen.getByRole('region', { name: 'Shared VPN' })).toHaveTextContent('not reported')
  expect(screen.getAllByText('none').length).toBeGreaterThan(0)
  expect(screen.getByRole('region', { name: 'Shared VPN' })).toHaveTextContent(/Deployed\s*no/)
})
