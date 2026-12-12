/* the setup checklist: nothing until both reads answer, then only the items still owed, and the
   recovery-key card only when there is a live key to save. */
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../test/helpers'
import { ChecklistPanel } from './ChecklistPanel'

afterEach(() => vi.unstubAllGlobals())

const session = (totp_enabled: boolean) => res({ username: 'admin', totp_enabled })
const encryption = (over: Record<string, unknown> = {}) => res({ encrypt: false, key_id: null, recovery_key_saved: false, ...over })

test('while an answer is missing, the panel renders nothing at all', () => {
  stubFetch({ 'GET /api/auth/session': session(false), 'GET /api/backups/encryption': encryption() })
  const { container } = render(<MemoryRouter><ChecklistPanel /></MemoryRouter>)
  expect(container).toBeEmptyDOMElement()
})

test('with 2FA missing it offers the one item and its page', async () => {
  stubFetch({ 'GET /api/auth/session': session(false), 'GET /api/backups/encryption': encryption() })
  render(<MemoryRouter><ChecklistPanel /></MemoryRouter>)
  expect(await screen.findByText(/Turn on two-factor sign-in\./)).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Open Auth' })).toHaveAttribute('href', '/settings/auth')
  expect(screen.queryByText(/Save your backup recovery key/)).toBeNull()
})

test('an unsaved live recovery key adds the item and places the card', async () => {
  stubFetch({
    'GET /api/auth/session': session(true),
    'GET /api/backups/encryption': encryption({ encrypt: true, key_id: 'key-1' }),
  })
  render(<MemoryRouter><ChecklistPanel /></MemoryRouter>)
  expect(await screen.findByText(/Save your backup recovery key\./)).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Open Backups' })).toHaveAttribute('href', '/settings/backups')
  expect(await screen.findByRole('region', { name: 'Save your recovery key' })).toBeInTheDocument()
})

test('both done renders nothing, not an empty card', async () => {
  const f = stubFetch({ 'GET /api/auth/session': session(true), 'GET /api/backups/encryption': encryption() })
  const { container } = render(<MemoryRouter><ChecklistPanel /></MemoryRouter>)
  await waitFor(() => expect(f.mock.calls.filter((c) => c[0] !== '/api/system/attention')).toHaveLength(2))
  await waitFor(() => expect(container).toBeEmptyDOMElement())
})
