import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { AuthProvider } from '../../../auth/AuthContext'
import { res, sent, stubFetch } from '../../../test/helpers'
import { Credentials } from './Credentials'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

const app = { id: 'sonarr', name: 'Sonarr', installed: true } as Schemas['AppDetail']
const cred = (name: string, over: Partial<Schemas['CredentialOut']> = {}): Schemas['CredentialOut'] => ({
  name, label: name, kind: 'api_key', harvest: 'preseed', rotatable: true, set: true, rotated_at: '2026-10-01T00:00:00Z',
  links: [{ consumer: 'prowlarr', capability: 'arr_tv' }], derived_from: null, in_use: true, source: null, ...over,
})
const list = (...c: Schemas['CredentialOut'][]) => res({ app: 'sonarr', credentials: c })
const show = (busy = false, onJob = vi.fn()) =>
  render(<MemoryRouter><AuthProvider><Credentials app={app} busy={busy} onJob={onJob} /></AuthProvider></MemoryRouter>)
const auth = {
  'GET /api/auth/setup': res({ setup_required: false }),
  'GET /api/auth/session': res({ username: 'admin' }),
}

test('the list shows facts and the links that use a secret, never a value', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key'), cred('pw', { set: false, rotated_at: null })) })
  show()
  expect(await screen.findByLabelText('api_key')).toHaveTextContent('api_key api_key (api_key, preseed) set, rotated 2026-10-01T00:00:00Z, used by prowlarr (arr_tv)')
  expect(screen.getByLabelText('pw')).toHaveTextContent('unset')
  expect(screen.getAllByRole('button', { name: 'Reveal' })).toHaveLength(1) // an unset secret has nothing to reveal
})

test('a 403 reauth_required opens the dialog and the reveal is retried once', async () => {
  let calls = 0
  const f = stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/auth/reauth': res({}),
    'POST /api/apps/sonarr/credentials/api_key/reveal': () =>
      ++calls === 1 ? res({ code: 'reauth_required', message: 'confirm your password' }, 403) : res({ name: 'api_key', value: 'test-value-1' }),
  })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  await userEvent.type(await screen.findByLabelText('Password'), 'pw-1')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
  expect(await screen.findByLabelText('Revealed api_key')).toHaveValue('test-value-1')
  expect(calls).toBe(2)
  expect(f.mock.calls.filter((c) => c[0] === '/api/auth/reauth')).toHaveLength(1)
})

test('cancelling the re-auth reveals nothing', async () => {
  stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ code: 'reauth_required', message: 'x' }, 403),
  })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('cancelled')
  expect(screen.queryByLabelText('Revealed api_key')).toBeNull()
})

test('a revealed value disappears after 30 s and its field is gone', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ name: 'api_key', value: 'test-value-1' }) })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  expect(await screen.findByLabelText('Revealed api_key')).toHaveValue('test-value-1')
  act(() => { vi.advanceTimersByTime(29_000) })
  expect(screen.getByLabelText('Revealed api_key')).toBeInTheDocument()
  act(() => { vi.advanceTimersByTime(1_500) })
  expect(screen.queryByLabelText('Revealed api_key')).toBeNull()
  expect(document.body).not.toHaveTextContent('test-value-1')
})

test('Hide clears the value and unmounting clears it too', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ name: 'api_key', value: 'test-value-1' }) })
  const { unmount } = show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Hide' }))
  expect(screen.queryByLabelText('Revealed api_key')).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Reveal' }))
  expect(await screen.findByLabelText('Revealed api_key')).toBeInTheDocument()
  unmount()
  expect(document.body).not.toHaveTextContent('test-value-1')
  expect(document.querySelector('input[readonly]')).toBeNull()
})

test('Rotate and Re-harvest appear only where they apply, and hand the job over', async () => {
  const f = stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': list(
      cred('api_key'), cred('made', { harvest: 'readback', rotatable: false }), cred('fixed', { rotatable: false })),
    'POST /api/apps/sonarr/credentials/api_key/rotate': res({ job_id: 3 }, 202),
    'POST /api/apps/sonarr/credentials/made/reharvest': res({ job_id: 4 }, 202),
  })
  const onJob = vi.fn()
  show(false, onJob)
  await screen.findByLabelText('made')
  expect(screen.getAllByRole('button', { name: 'Rotate' })).toHaveLength(1)
  expect(screen.getAllByRole('button', { name: 'Re-harvest' })).toHaveLength(1)
  expect(screen.getByText('Made by the app: rotate it inside the app, then Re-harvest.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Rotate' }))
  await userEvent.click(screen.getByRole('button', { name: 'Re-harvest' }))
  expect(onJob.mock.calls).toEqual([[3], [4]])
  expect(sent(f, 'POST /api/apps/sonarr/credentials/api_key/rotate')).toBeDefined()
})

test('job buttons are disabled while a job runs', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')) })
  show(true)
  expect(await screen.findByRole('button', { name: 'Rotate' })).toBeDisabled()
})

test('a derived secret offers no actions', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('hash', { derived_from: 'password', rotatable: false })) })
  show()
  expect(await screen.findByText('hash is derived from password.')).toBeInTheDocument()
  expect(screen.queryByRole('button')).toBeNull()
  expect(screen.queryByLabelText('New value for hash')).toBeNull()
})

test('the enter form clears its input after submit and never shows the value, also on failure', async () => {
  const f = stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'PUT /api/apps/sonarr/secrets/api_key': (init) =>
      JSON.parse(init.body as string).action === 'reset'
        ? res({ code: 'conflict', message: 'option changes not deployed yet' }, 409)
        : res({ app: 'sonarr', secret: 'api_key', action: 'current', job_id: null }),
  })
  show()
  const box = await screen.findByLabelText('New value for api_key')
  expect(box).toHaveAttribute('type', 'password')
  await userEvent.type(box, 'test-value-1')
  await userEvent.click(screen.getByRole('button', { name: 'Use as current value' }))
  expect(JSON.parse(sent(f, 'PUT /api/apps/sonarr/secrets/api_key')?.body as string)).toEqual({ value: 'test-value-1', action: 'current' })
  expect(box).toHaveValue('')
  expect(document.body).not.toHaveTextContent('test-value-1')
  await userEvent.type(box, 'test-value-2')
  await userEvent.click(screen.getByRole('button', { name: 'Reset to this value' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('not deployed yet')
  expect(box).toHaveValue('')
  expect(document.body).not.toHaveTextContent('test-value-2')
})

test('reset is offered for every rotatable secret, preseed or hooked harvest-none, and its job is handed over', async () => {
  stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': list(cred('api_key'), cred('seeded', { harvest: 'none' }),
      cred('made', { harvest: 'readback', rotatable: false })),
    'PUT /api/apps/sonarr/secrets/api_key': res({ app: 'sonarr', secret: 'api_key', action: 'reset', job_id: 6 }, 202),
  })
  const onJob = vi.fn()
  show(false, onJob)
  await screen.findByLabelText('made')
  expect(screen.getAllByRole('button', { name: 'Reset to this value' })).toHaveLength(2)
  await userEvent.type(screen.getByLabelText('New value for api_key'), 'test-value-1')
  await userEvent.click(screen.getAllByRole('button', { name: 'Reset to this value' })[0])
  await vi.waitFor(() => expect(onJob).toHaveBeenCalledWith(6))
})

test('Rotate hides a revealed value, which the job is about to replace', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ name: 'api_key', value: 'test-value-1' }),
    'POST /api/apps/sonarr/credentials/api_key/rotate': res({ job_id: 3 }, 202) })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  expect(await screen.findByLabelText('Revealed api_key')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Rotate' }))
  expect(screen.queryByLabelText('Revealed api_key')).toBeNull()
  expect(document.body).not.toHaveTextContent('test-value-1')
})

test('Reset to this value hides a revealed value', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ name: 'api_key', value: 'test-value-1' }),
    'PUT /api/apps/sonarr/secrets/api_key': res({ app: 'sonarr', secret: 'api_key', action: 'reset', job_id: 5 }, 202) })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  expect(await screen.findByLabelText('Revealed api_key')).toBeInTheDocument()
  await userEvent.type(screen.getByLabelText('New value for api_key'), 'test-value-2')
  await userEvent.click(screen.getByRole('button', { name: 'Reset to this value' }))
  expect(screen.queryByLabelText('Revealed api_key')).toBeNull()
})

test('a revealed value is never written to the console', async () => {
  const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}))
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ name: 'api_key', value: 'test-value-console' }) })
  const { unmount } = show()
  await userEvent.click(await screen.findByRole('button', { name: 'Reveal' }))
  expect(await screen.findByLabelText('Revealed api_key')).toHaveValue('test-value-console')
  await userEvent.click(screen.getByRole('button', { name: 'Hide' }))
  unmount()
  for (const s of spies) {
    expect(JSON.stringify(s.mock.calls)).not.toContain('test-value-console')
    s.mockRestore()
  }
})

test('the label is the header and the technical id stays beside it, small', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key', { label: 'API key' })) })
  const { container } = show()
  const row = await screen.findByLabelText('api_key')
  expect(row.querySelector('strong.app-cred-label')).toHaveTextContent('API key')
  expect(row.querySelector('code.app-cred-id')).toHaveTextContent('api_key')
  expect(screen.getByLabelText('New value for API key')).toBeInTheDocument()
  expect(container.querySelector('[role="note"]')).toBeNull() // in use: nothing to warn about
})

test('a password the app does not use says so; reveal still works and is labelled', async () => {
  stubFetch({ ...auth,
    'GET /api/apps/sonarr/credentials': list(cred('admin_password', { kind: 'password', label: 'Admin password', in_use: false })),
    'POST /api/apps/sonarr/credentials/admin_password/reveal': res({ name: 'admin_password', value: 'test-value-1', in_use: false }) })
  show()
  const note = await screen.findByRole('note')
  expect(note).toHaveTextContent("The app still uses its own password; Stackhull's stored value is not applied. "
    + "Enter the app's real password with Use as current value, or Rotate to let Stackhull set a new one.")
  expect(screen.getByText('Stored value, not in use by the app')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Reveal' }))
  const shown = await screen.findByLabelText('Revealed admin_password')
  expect(shown).toHaveValue('test-value-1')
  expect(shown).toHaveAttribute('aria-describedby', note.id)
})

test('an unconfirmed password gets the softer note; a confirmed one none', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(
    cred('pw', { kind: 'password', in_use: null }), cred('ok', { kind: 'password', in_use: true })) })
  show()
  expect(await screen.findByRole('note')).toHaveTextContent('Not confirmed as the app')
  expect(screen.getAllByRole('note')).toHaveLength(1)
  expect(screen.queryByText(/still uses its own password/)).toBeNull()
})

test('Reveal and Hide share one button and one fixed value box, so nothing moves', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')),
    'POST /api/apps/sonarr/credentials/api_key/reveal': res({ name: 'api_key', value: 'a-very-long-test-value-that-must-not-widen-the-box' }) })
  show()
  const row = await screen.findByLabelText('api_key')
  const toggle = screen.getByRole('button', { name: 'Reveal' })
  const copy = screen.getByRole('button', { name: 'Copy' })
  expect(copy).toBeDisabled()
  const before = row.querySelectorAll('.app-cred-reveal > *')
  expect(row.querySelectorAll('.app-cred-value')).toHaveLength(1)
  await userEvent.click(toggle)
  await screen.findByLabelText('Revealed api_key')
  expect(screen.getByRole('button', { name: 'Hide' })).toBe(toggle) // the same element, same width class
  expect(toggle).toHaveClass('app-cred-toggle')
  expect(screen.getByRole('button', { name: 'Copy' })).toBe(copy)
  expect(copy).toBeEnabled()
  const after = row.querySelectorAll('.app-cred-reveal > *')
  expect(after).toHaveLength(before.length) // the box is swapped in place, no button appears or disappears
  expect(row.querySelectorAll('.app-cred-value')).toHaveLength(1)
  expect(after[0]).toHaveClass('app-cred-value')
})

test('Check queues a credentials verify job and hands it to the job view', async () => {
  const onJob = vi.fn()
  const f = stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': res({ app: 'sonarr', verifiable: true, credentials: [cred('api_key')] }),
    'POST /api/apps/sonarr/credentials/verify': res({ job_id: 9 }, 202),
  })
  show(false, onJob)
  await userEvent.click(await screen.findByRole('button', { name: 'Check' }))
  expect(onJob).toHaveBeenCalledWith(9)
  expect(sent(f, 'POST /api/apps/sonarr/credentials/verify')).toBeDefined()
})

test('Check is absent without a verifier and disabled while a job runs', async () => {
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': list(cred('api_key')) })
  const { unmount } = show()
  await screen.findByLabelText('api_key')
  expect(screen.queryByRole('button', { name: 'Check' })).toBeNull()
  unmount()
  stubFetch({ ...auth, 'GET /api/apps/sonarr/credentials': res({ app: 'sonarr', verifiable: true, credentials: [cred('api_key')] }) })
  show(true)
  expect(await screen.findByRole('button', { name: 'Check' })).toBeDisabled()
})

test('each stored value says when it was last checked, with the reason when unknown', async () => {
  const at = new Date(Date.now() - 5 * 60_000).toISOString()
  stubFetch({
    ...auth,
    'GET /api/apps/sonarr/credentials': list(
      cred('api_key', { verified_at: at, last_check: { verdict: 'accepted', reason: 'login accepted', status: '2xx', at } }),
      cred('pw', { last_check: { verdict: 'unknown', reason: 'unreachable', status: null, at } }),
      cred('other'),
    ),
  })
  show()
  expect(await screen.findByLabelText('api_key')).toHaveTextContent('Checked 5 min ago')
  expect(screen.getByLabelText('api_key')).not.toHaveTextContent('login accepted')
  expect(screen.getByLabelText('pw')).toHaveTextContent('Checked 5 min ago (unreachable)')
  expect(screen.getByLabelText('other')).not.toHaveTextContent('Checked')
})
