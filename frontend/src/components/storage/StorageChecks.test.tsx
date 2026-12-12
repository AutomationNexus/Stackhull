/* storage checks: every row says its id, status and message; the hardlink badge is OK only when both
   hardlink checks pass, and a caller's remedy wording replaces the API's hint. */
import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { StorageChecks } from './StorageChecks'

const check = (over: Record<string, unknown>): Schemas['CheckOut'] => ({
  id: 'storage.free', status: 'ok', summary: 'plenty of room', hint: null, ...over,
} as unknown as Schemas['CheckOut'])

const both = [
  check({ id: 'storage.same_device', summary: 'one device' }),
  check({ id: 'storage.hardlink', summary: 'hardlinks work' }),
]

test('each check is a row with its hint, and both hardlink checks pass', () => {
  const { container } = render(<StorageChecks checks={[...both, check({ hint: 'free space' })]} />)
  expect(screen.getByRole('list', { name: 'Storage checks' })).toHaveTextContent('storage.free: ok, plenty of room (free space)')
  expect(screen.getByText('Hardlinks: OK')).toBeInTheDocument()
  expect(container.querySelector('[data-hardlinks]')).toHaveAttribute('data-hardlinks', 'ok')
})

test('a failing hardlink check fails the badge, and the remedy can be the caller\'s wording', () => {
  const { container } = render(<StorageChecks
    checks={[check({ id: 'storage.same_device', status: 'warn', summary: 'two devices' }), check({ id: 'storage.hardlink', summary: 'ok' })]}
    remedy={(c) => (c.id === 'storage.same_device' ? 'Put them on one filesystem' : null)} />)
  expect(screen.getAllByText(/Put them on one filesystem/)).toHaveLength(2)
  expect(container.querySelector('[data-hardlinks]')).toHaveTextContent('Put them on one filesystem')
  expect(container.querySelector('[data-hardlinks]')).toHaveAttribute('data-hardlinks', 'fail')
})

test('no hardlink checks at all is "not checked", not a success', () => {
  render(<StorageChecks checks={[check({})]} />)
  expect(screen.getByText('Hardlinks: not checked')).toBeInTheDocument()
})
