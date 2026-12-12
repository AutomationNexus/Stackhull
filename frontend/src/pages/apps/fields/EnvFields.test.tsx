/* the manifest-settings generator and the extra-variable rows: each control reports its own key, a reset
   is null (back to the default), and a secret's value is a write-only input. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import type { Extra } from './model'
import { ExtraEnvFields, SettingsFields } from './EnvFields'

const specs = [
  { key: 'debug', label: 'Debug', type: 'bool', default: false, help: 'turn it on' },
  { key: 'mode', label: 'Mode', type: 'enum', default: 'a', choices: ['a', 'b'] },
  { key: 'count', label: 'Count', type: 'int', default: 1, min: 0, max: 9 },
] as unknown as Schemas['SettingOut'][]

test('a bool is a toggle that follows the default until touched, and resets to null', () => {
  const onChange = vi.fn()
  render(<SettingsFields specs={specs} draft={{ debug: null, mode: 'b', count: '2' }} errors={{}} onChange={onChange} />)
  const box = screen.getByRole('checkbox', { name: 'Debug' })
  expect(box).not.toBeChecked()
  fireEvent.click(box)
  expect(onChange).toHaveBeenCalledWith('debug', true)
  expect(screen.getByText('turn it on')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Reset Debug' })).toBeDisabled() // already the default
})

test('an enum offers the default and the choices, and the empty option means null', () => {
  const onChange = vi.fn()
  render(<SettingsFields specs={specs} draft={{ debug: null, mode: 'b', count: '2' }} errors={{}} onChange={onChange} />)
  const select = screen.getByLabelText('Mode')
  expect(select).toHaveValue('b')
  expect(screen.getByRole('option', { name: '(default: a)' })).toBeInTheDocument()
  fireEvent.change(select, { target: { value: '' } })
  expect(onChange).toHaveBeenCalledWith('mode', null)
  expect(screen.getByRole('button', { name: 'Reset Mode' })).toBeEnabled()
})

test('an int uses a number input with the schema bounds, and its reset is null', () => {
  const onChange = vi.fn()
  render(<SettingsFields specs={specs} draft={{ debug: null, mode: 'b', count: '2' }} errors={{}} onChange={onChange} />)
  const input = screen.getByLabelText('Count')
  expect(input).toHaveAttribute('type', 'number')
  expect(input).toHaveAttribute('min', '0')
  expect(input).toHaveAttribute('max', '9')
  fireEvent.change(input, { target: { value: '3' } })
  expect(onChange).toHaveBeenCalledWith('count', '3')
  fireEvent.click(screen.getByRole('button', { name: 'Reset Count' }))
  expect(onChange).toHaveBeenCalledWith('count', null)
})

test('a setting\'s error is tied to its control by path', () => {
  render(<SettingsFields specs={specs} draft={{ debug: null, mode: 'b', count: '2' }}
    errors={{ 'settings.count': ['Must be at most 9'] }} onChange={vi.fn()} />)
  expect(screen.getByRole('alert')).toHaveTextContent('Must be at most 9')
  expect(screen.getByLabelText('Count')).toHaveAttribute('aria-invalid', 'true')
})

test('extra rows: edit, secret toggle, remove and add all report the whole list', () => {
  const onChange = vi.fn()
  const rows: Extra[] = [{ name: 'A', secret: false, value: 'x' }, { name: 'B', secret: true }]
  render(<ExtraEnvFields rows={rows} errors={{}} onChange={onChange} />)

  fireEvent.change(screen.getAllByLabelText('Name')[0], { target: { value: 'A2' } })
  expect(onChange).toHaveBeenLastCalledWith([{ name: 'A2', secret: false, value: 'x' }, { name: 'B', secret: true }])

  fireEvent.click(screen.getAllByRole('checkbox', { name: 'Secret' })[0])
  expect(onChange).toHaveBeenLastCalledWith([{ name: 'A', secret: true, value: 'x' }, { name: 'B', secret: true }])

  const value = screen.getAllByLabelText('Value')[1]
  expect(value).toHaveAttribute('type', 'password')
  expect(value).toHaveAttribute('placeholder', '•••')
  expect(screen.getByRole('button', { name: 'Remove B' })).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Remove A' }))
  expect(onChange).toHaveBeenLastCalledWith([{ name: 'B', secret: true }])
  fireEvent.click(screen.getByRole('button', { name: 'Add variable' }))
  expect(onChange).toHaveBeenLastCalledWith([...rows, { name: '', secret: false, value: '' }])
})

test('an extra list error is a banner, and an unnamed row still has a remove name', () => {
  render(<ExtraEnvFields rows={[{ name: '', secret: false, value: '' }]} errors={{ extra_env: ['Remove the secret named A'] }} onChange={vi.fn()} />)
  expect(screen.getByRole('alert')).toHaveTextContent('Remove the secret named A')
  expect(screen.getByRole('button', { name: 'Remove variable' })).toBeInTheDocument()
})
