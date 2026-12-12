/* the recovery key dialog cannot be dismissed before the ack route took; a failed ack keeps it open
   with its message, and Escape never drops the key without the ack. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../test/helpers'
import { RecoveryKeyDialog } from './RecoveryKeyDialog'

afterEach(() => vi.unstubAllGlobals())

test('Close is disabled until the key is marked saved, then the ack runs and the dialog closes', async () => {
  stubFetch({ 'POST /api/backups/encryption/recovery-key/ack': res({ ok: true }) })
  const onClose = vi.fn()
  render(<RecoveryKeyDialog recoveryKey="AAAA-BBBB" onClose={onClose} />)
  expect(screen.getByText('This key is shown once. Without it an encrypted backup cannot be restored on another host.')).toBeInTheDocument()
  expect(screen.getByLabelText('Recovery key')).toHaveTextContent('AAAA-BBBB')
  const close = screen.getByRole('button', { name: 'Close' })
  expect(close).toBeDisabled()

  fireEvent.click(screen.getByRole('checkbox', { name: /I saved the recovery key/ }))
  expect(close).toBeEnabled()
  fireEvent.click(close)
  await vi.waitFor(() => expect(onClose).toHaveBeenCalledTimes(1))
})

test('a failed ack shows its message and keeps the dialog open', async () => {
  stubFetch({ 'POST /api/backups/encryption/recovery-key/ack': res({ code: 'internal', message: 'activity log is full' }, 500) })
  const onClose = vi.fn()
  render(<RecoveryKeyDialog recoveryKey="AAAA-BBBB" onClose={onClose} />)
  fireEvent.click(screen.getByRole('checkbox', { name: /I saved the recovery key/ }))
  fireEvent.click(screen.getByRole('button', { name: 'Close' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('activity log is full')
  expect(onClose).not.toHaveBeenCalled()
  expect(screen.getByRole('button', { name: 'Close' })).toBeEnabled()
})

test('Escape is always cancelled: it never drops the key without the ack', () => {
  render(<RecoveryKeyDialog recoveryKey="AAAA-BBBB" onClose={vi.fn()} />)
  const cancel = new Event('cancel', { cancelable: true })
  fireEvent(screen.getByRole('dialog'), cancel)
  expect(cancel.defaultPrevented).toBe(true)
})

test('the Copy button asks the clipboard for the same text', () => {
  const writeText = vi.fn(async () => undefined)
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
  render(<RecoveryKeyDialog recoveryKey="AAAA-BBBB" onClose={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
  expect(writeText).toHaveBeenCalledWith('AAAA-BBBB')
})
