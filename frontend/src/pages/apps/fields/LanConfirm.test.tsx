/* the LAN-subnet guardrail confirm: each path is shown as the value that was refused, the wording is
   one or many, Escape is Cancel, and focus starts on Cancel. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { LanConfirm } from './LanConfirm'

test('one path names its subnet, with the singular wording and Cancel focused', () => {
  render(<LanConfirm paths={['vpn.lan_subnets[0]']} subnets={['10.0.0.0/8']} onConfirm={vi.fn()} onCancel={vi.fn()} />)
  const ask = screen.getByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  expect(ask).toHaveTextContent('10.0.0.0/8')
  expect(ask).toHaveTextContent('Traffic to this subnet skips the VPN: every app whose StackHull address is inside it would bypass the tunnel.')
  expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus()
  expect(screen.getByRole('button', { name: 'Confirm and save' })).toBeEnabled()
})

test('several paths are listed and say "these subnets"; a path with no entry is shown as itself', () => {
  render(<LanConfirm paths={['vpn.lan_subnets[0]', 'vpn.lan_subnets[5]']} subnets={['10.0.0.0/8']} onConfirm={vi.fn()} onCancel={vi.fn()} />)
  const list = screen.getByRole('list', { name: 'LAN subnets to confirm' })
  expect(list).toHaveTextContent('10.0.0.0/8')
  expect(list).toHaveTextContent('vpn.lan_subnets[5]')
  expect(screen.getByText(/every app whose StackHull address is inside one of them/)).toBeInTheDocument()
})

test('Confirm reports the save, Escape cancels, and busy disables the save but not Cancel', () => {
  const onConfirm = vi.fn()
  const onCancel = vi.fn()
  const { rerender } = render(<LanConfirm paths={['vpn.lan_subnets[0]']} subnets={['10.0.0.0/8']} onConfirm={onConfirm} onCancel={onCancel} />)
  fireEvent.click(screen.getByRole('button', { name: 'Confirm and save' }))
  expect(onConfirm).toHaveBeenCalledTimes(1)
  fireEvent.keyDown(screen.getByRole('alertdialog'), { key: 'Escape' })
  expect(onCancel).toHaveBeenCalledTimes(1)

  rerender(<LanConfirm paths={['vpn.lan_subnets[0]']} subnets={['10.0.0.0/8']} busy onConfirm={onConfirm} onCancel={onCancel} />)
  expect(screen.getByRole('button', { name: 'Confirm and save' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled()
})
