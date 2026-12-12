/* the timed grants as they stand: read-only, with each grant's expiry in words and its reachable
   apps as in-app links. */
import { render, screen, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { GrantsPanel } from './GrantsPanel'

const at = (ui: ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>)

test('no active grants is a sentence, and the page that creates them is linked', () => {
  at(<GrantsPanel grants={[]} />)
  expect(screen.getByText('No active grants.')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Create or revoke grants on Networks & ports' })).toHaveAttribute('href', '/settings/network')
  expect(screen.queryByRole('table')).toBeNull()
})

test('a grant names its tool, app link, network, expiry and reachable apps', () => {
  const grants = [{
    id: 7, tool: 'playwright', app: 'plex', network: 'media',
    expires_at: '2026-01-02T03:00:00Z', seconds_left: 7200,
    reachable_apps: ['sonarr', 'a/b'],
  }] as unknown as Schemas['GrantOut'][]
  at(<GrantsPanel grants={grants} />)
  const table = screen.getByRole('table')
  expect(table).toHaveTextContent('playwright')
  expect(within(table).getByRole('link', { name: 'plex' })).toHaveAttribute('href', '/apps/plex')
  expect(table).toHaveTextContent('expires 2026-01-02 03:00 UTC')
  expect(table).toHaveTextContent('(120 min left)')
  expect(within(table).getByRole('link', { name: 'sonarr' })).toHaveAttribute('href', '/apps/sonarr')
  expect(within(table).getByRole('link', { name: 'a/b' })).toHaveAttribute('href', '/apps/a%2Fb')
})
