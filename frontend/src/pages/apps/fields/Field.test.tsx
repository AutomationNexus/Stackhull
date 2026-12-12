/* the API-error-aware Field wrapper: a message for its exact path appears, tied to the control. */
import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import { Input } from '../../../components/ui/Field'
import { Field } from './Field'

test('a message for its own path renders as the field error and describes the control', () => {
  render(
    <Field label="Port" errors={{ 'ports.0.host': ['Must be between 1 and 65535'] }} at="ports.0.host">
      <Input />
    </Field>,
  )
  expect(screen.getByRole('alert')).toHaveTextContent('Must be between 1 and 65535')
  expect(screen.getByLabelText('Port')).toHaveAccessibleDescription(/Must be between 1 and 65535/)
  expect(screen.getByLabelText('Port')).toHaveAttribute('aria-invalid', 'true')
})

test('messages for other paths stay off this field', () => {
  render(
    <Field label="Port" errors={{ 'ports.0.container': ['Required'] }} at="ports.0.host">
      <Input />
    </Field>,
  )
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByLabelText('Port')).not.toHaveAttribute('aria-invalid')
})
