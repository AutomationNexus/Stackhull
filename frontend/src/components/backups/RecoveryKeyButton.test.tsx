/* "Show recovery key" posts once and shows the key in a dialog; the key is not fetched on mount. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../test/helpers'
import { RecoveryKeyButton } from './RecoveryKeyButton'

afterEach(() => vi.unstubAllGlobals())

test('no request on mount, and one click reveals the key in the dialog', async () => {
  const f = stubFetch({ 'POST /api/backups/encryption/recovery-key': res({ recovery_key: 'AAAA-BBBB-CCCC' }) })
  const onSaved = vi.fn()
  render(<RecoveryKeyButton onSaved={onSaved} />)
  expect(f).not.toHaveBeenCalled()
  fireEvent.click(screen.getByRole('button', { name: 'Show recovery key' }))
  expect(await screen.findByRole('heading', { name: 'Backup recovery key' })).toBeInTheDocument()
  expect(screen.getByText('AAAA-BBBB-CCCC')).toBeInTheDocument()
  expect(f.mock.calls.filter((c) => c[0] === '/api/backups/encryption/recovery-key')).toHaveLength(1)
})

test('a refused reveal is an alert, not a dialog', async () => {
  stubFetch({ 'POST /api/backups/encryption/recovery-key': res({ code: 'reauth_required', message: 'Confirm your password' }, 401) })
  render(<RecoveryKeyButton />)
  fireEvent.click(screen.getByRole('button', { name: 'Show recovery key' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Confirm your password')
  expect(screen.queryByRole('heading', { name: 'Backup recovery key' })).toBeNull()
})

test('the disabled prop keeps the button disabled', () => {
  render(<RecoveryKeyButton disabled />)
  expect(screen.getByRole('button', { name: 'Show recovery key' })).toBeDisabled()
})
