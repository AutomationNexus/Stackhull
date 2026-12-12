/* a typed phrase gates a destructive action; `requireExact` gates the button, and a failed submit
   keeps the dialog (and its error) open instead of dismissing. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { PhraseDialog } from './PhraseDialog'

const props = (over: Partial<Parameters<typeof PhraseDialog>[0]> = {}) => ({
  title: 'Delete the stack', phrase: 'delete sonarr', confirmLabel: 'Delete', onSubmit: vi.fn(async () => undefined),
  onCancel: vi.fn(), ...over,
})

test('the phrase is named in the label, and the button needs it typed exactly when required', () => {
  const p = props({ requireExact: true, children: <p>This cannot be undone.</p> })
  render(<PhraseDialog {...p} />)
  expect(screen.getByRole('heading', { name: 'Delete the stack' })).toBeInTheDocument()
  expect(screen.getByText('This cannot be undone.')).toBeInTheDocument()
  const button = screen.getByRole('button', { name: 'Delete' })
  expect(button).toBeDisabled()

  const input = screen.getByLabelText('Type "delete sonarr" to confirm')
  fireEvent.change(input, { target: { value: 'delete sonarr!' } })
  expect(button).toBeDisabled()
  fireEvent.change(input, { target: { value: '  delete sonarr  ' } })
  expect(button).toBeEnabled()
  fireEvent.click(button)
  expect(p.onSubmit).toHaveBeenCalledWith('delete sonarr')
})

test('without requireExact any non-blank phrase submits, and blank does not', () => {
  const p = props()
  render(<PhraseDialog {...p} />)
  const button = screen.getByRole('button', { name: 'Delete' })
  expect(button).toBeDisabled()
  fireEvent.change(screen.getByLabelText('Type "delete sonarr" to confirm'), { target: { value: 'anything' } })
  expect(button).toBeEnabled()
  fireEvent.click(button)
  expect(p.onSubmit).toHaveBeenCalledWith('anything')
})

test('a refused submit shows its message and leaves the dialog open, not busy', async () => {
  const p = props({ onSubmit: vi.fn(async () => { throw new Error('server said no') }) })
  render(<PhraseDialog {...p} />)
  fireEvent.change(screen.getByLabelText('Type "delete sonarr" to confirm'), { target: { value: 'delete sonarr' } })
  fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Request failed')
  expect(screen.getByRole('button', { name: 'Delete' })).toBeEnabled()
})

test('Cancel calls the page, and Escape is the page\'s too', () => {
  const p = props()
  render(<PhraseDialog {...p} />)
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(p.onCancel).toHaveBeenCalledTimes(1)
  fireEvent(screen.getByRole('dialog'), new Event('cancel', { cancelable: true }))
  expect(p.onCancel).toHaveBeenCalledTimes(2)
})
