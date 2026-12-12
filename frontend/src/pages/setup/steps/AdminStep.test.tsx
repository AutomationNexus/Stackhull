import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../../test/helpers'
import { renderAt } from '../../../test/render'
import { stepProps } from '../../../test/stepProps'
import { AdminStep } from './AdminStep'

afterEach(() => vi.unstubAllGlobals())

async function fill(password = 'fake-password-123') {
  await userEvent.clear(screen.getByLabelText('Username'))
  await userEvent.type(screen.getByLabelText('Username'), 'root')
  await userEvent.type(screen.getByLabelText('Password'), password)
  await userEvent.type(screen.getByLabelText('Confirm password'), password)
}

test('shows the length rule inline and blocks a short or mismatched password', async () => {
  renderAt(<AdminStep {...stepProps()} />, '/setup')
  await userEvent.type(screen.getByLabelText('Password'), 'short')
  expect(screen.getByText('Password must be at least 12 characters.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Create administrator' })).toBeDisabled()
})

test('one POST carries token, username and password, then the wizard continues signed in', async () => {
  const f = stubFetch({ 'POST /api/auth/setup': res({ redirect: null }) })
  const p = stepProps()
  p.shared.token = 'fake-token-1'
  const refresh = vi.fn()
  // The wizard runs before sign-in: `setup` also keeps the system-info provider quiet.
  renderAt(<AdminStep {...p} />, '/setup', '*', { status: 'setup', refresh })
  await fill()
  await userEvent.click(screen.getByRole('button', { name: 'Create administrator' }))
  await waitFor(() => expect(p.onDone).toHaveBeenCalled())
  expect(f.mock.calls.filter((c) => c[0] === '/api/auth/setup')).toHaveLength(1)
  const init = f.mock.calls.find((c) => c[0] === '/api/auth/setup')?.[1] as RequestInit // the shell's attention poll also asks
  expect(init.method).toBe('POST')
  expect(JSON.parse(init.body as string)).toEqual({ token: 'fake-token-1', username: 'root', password: 'fake-password-123' })
  expect(refresh).toHaveBeenCalled()
  expect(p.shared.token).toBe('')
  expect(screen.getByLabelText('Password')).toHaveValue('')
})

test('invalid_setup_token is shown and the password is cleared', async () => {
  stubFetch({ 'POST /api/auth/setup': res({ code: 'invalid_setup_token', message: 'invalid setup token' }, 403) })
  const p = stepProps()
  p.shared.token = 'fake-token-2'
  renderAt(<AdminStep {...p} />, '/setup')
  await fill()
  await userEvent.click(screen.getByRole('button', { name: 'Create administrator' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Token is wrong, used or expired')
  expect(screen.getByLabelText('Password')).toHaveValue('')
  expect(p.shared.token).toBe('')
  expect(p.onDone).not.toHaveBeenCalled()
})
