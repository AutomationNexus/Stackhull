import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { configureClient } from '../../api/client'
import { NAV } from '../../nav'
import { held, res, sent, sentCount, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { Auth, PASSWORD_ONLY_NOTE } from './Auth'

beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })

const group = (values: object, reasons = {}) => res({ values, read_only: Object.keys(reasons), read_only_reasons: reasons })
const totp = (enabled = false) =>
  res({ enabled, enrolled_at: enabled ? '2026-10-01T00:00:00Z' : null, recovery_codes_left: enabled ? 10 : 0 })
const routes = (domain: string | null, rest = {}) => ({
  'GET /api/settings/auth': group({ session_ttl: 604800, session_idle: 86400, reauth_window: 300, shell_enabled: false }),
  'GET /api/settings/edge': group({ domain }),
  'GET /api/auth/totp': totp(false),
  ...rest,
})
const open = () => renderAt(<Auth />, '/settings/auth')

test('the nav has an Auth entry', () => {
  expect(NAV).toContainEqual({ path: '/settings/auth', label: 'Auth', section: 'Settings' })
})

test('the password-only note shows exactly while a domain is set', async () => {
  stubFetch(routes('example.com'))
  open()
  expect(await screen.findByText(PASSWORD_ONLY_NOTE)).toBeInTheDocument()
  expect(await screen.findByText('SSO cookie domain: .example.com')).toBeInTheDocument()
})

test('the note text is the agreed wording', () => {
  expect(PASSWORD_ONLY_NOTE).toBe(
    'The panel login is password-only and the panel is reachable from the internet. Use a long unique password, or reach the panel through an SSH tunnel.',
  )
})

test('without a domain there is no note and the cookie domain reads none', async () => {
  stubFetch(routes(null))
  open()
  expect(await screen.findByText('SSO cookie domain: none (no domain)')).toBeInTheDocument()
  expect(screen.queryByText(PASSWORD_ONLY_NOTE)).not.toBeInTheDocument()
})

test('sessions show hours and minutes and send seconds; shell_enabled is never sent', async () => {
  const f = stubFetch(routes(null, { 'PUT /api/settings/auth': group({}) }))
  open()
  expect(await screen.findByLabelText('Session lifetime (hours)')).toHaveValue(168)
  expect(screen.getByLabelText('Re-auth window (minutes)')).toHaveValue(5)
  await userEvent.clear(screen.getByLabelText('Idle timeout (hours)'))
  await userEvent.type(screen.getByLabelText('Idle timeout (hours)'), '12')
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByText('Saved.')).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'PUT /api/settings/auth')!.body as string)).toEqual({ session_ttl: 604800, session_idle: 43200, reauth_window: 300 })
})

test('the password change clears every input and says other logins were signed out', async () => {
  const f = stubFetch(routes(null, { 'POST /api/auth/password': res(undefined, 204) }))
  open()
  await userEvent.type(await screen.findByLabelText('Current password'), 'TEST-old')
  await userEvent.type(screen.getByLabelText('New password'), 'TEST-new-1')
  await userEvent.type(screen.getByLabelText('Confirm new password'), 'TEST-new-1')
  await userEvent.click(screen.getByRole('button', { name: 'Change password' }))
  expect(await screen.findByText(/Every other login was signed out/)).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/auth/password')!.body as string)).toEqual({ current_password: 'TEST-old', new_password: 'TEST-new-1' })
  for (const l of ['Current password', 'New password', 'Confirm new password']) expect(screen.getByLabelText(l)).toHaveValue('')
})

test('with TOTP on the password change asks for a code and sends it', async () => {
  const f = stubFetch(routes(null, { 'GET /api/auth/totp': totp(true), 'POST /api/auth/password': res(undefined, 204) }))
  open()
  await userEvent.type(await screen.findByLabelText('Current password'), 'TEST-old')
  await userEvent.type(screen.getByLabelText('New password'), 'TEST-new-1')
  await userEvent.type(screen.getByLabelText('Confirm new password'), 'TEST-new-1')
  const button = screen.getByRole('button', { name: 'Change password' })
  expect(button).toBeDisabled()
  await userEvent.type(await screen.findByLabelText('Authenticator code'), '123456')
  await userEvent.click(button)
  expect(await screen.findByText(/Every other login was signed out/)).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/auth/password')!.body as string)).toEqual(
    { current_password: 'TEST-old', new_password: 'TEST-new-1', code: '123456' })
  expect(screen.getByLabelText('Authenticator code')).toHaveValue('')
})

test('a wrong current password (401) shows the API message, clears the inputs and keeps the session', async () => {
  const onUnauthorized = vi.fn()
  configureClient({ onUnauthorized, requestReauth: async () => false })
  stubFetch(routes(null, { 'POST /api/auth/password': res({ code: 'unauthorized', message: 'invalid credentials' }, 401) }))
  open()
  await userEvent.type(await screen.findByLabelText('Current password'), 'TEST-bad')
  await userEvent.type(screen.getByLabelText('New password'), 'TEST-new-1')
  await userEvent.type(screen.getByLabelText('Confirm new password'), 'TEST-new-1')
  await userEvent.click(screen.getByRole('button', { name: 'Change password' }))
  expect(await screen.findByText('invalid credentials')).toBeInTheDocument()
  expect(screen.getByLabelText('Current password')).toHaveValue('')
  expect(onUnauthorized).not.toHaveBeenCalled()
})

test('turning the shell on asks for re-auth and retries; the checkbox follows the setting', async () => {
  let puts = 0
  const f = stubFetch(routes(null, {
    'POST /api/auth/reauth': res({}),
    'PUT /api/settings/auth': () => (++puts === 1 ? res({ code: 'reauth_required', message: 'confirm' }, 403) : group({})),
  }))
  configureClient({ onUnauthorized: vi.fn(), requestReauth: async () => true })
  open()
  const box = await screen.findByRole('checkbox', { name: /Allow a shell/ })
  expect(box).not.toBeChecked()
  expect(screen.getByText(/closes every open shell/)).toBeInTheDocument()
  await userEvent.click(box)
  await waitFor(() => expect(puts).toBe(2))
  expect(f.mock.calls.filter((c) => c[1]?.method === 'PUT').map((c) => JSON.parse(c[1]!.body as string))).toEqual([
    { shell_enabled: true }, { shell_enabled: true },
  ])
})

test('turning the shell off sends one PUT with no re-auth', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: vi.fn(), requestReauth })
  const f = stubFetch({
    ...routes(null, { 'PUT /api/settings/auth': group({}) }),
    'GET /api/settings/auth': group({ session_ttl: 604800, session_idle: 86400, reauth_window: 300, shell_enabled: true }),
  })
  open()
  const box = await screen.findByRole('checkbox', { name: /Allow a shell/ })
  expect(box).toBeChecked()
  await userEvent.click(box)
  await waitFor(() => expect(sent(f, 'PUT /api/settings/auth')).toBeDefined())
  expect(JSON.parse(sent(f, 'PUT /api/settings/auth')!.body as string)).toEqual({ shell_enabled: false })
  expect(requestReauth).not.toHaveBeenCalled()
})

const SECRET = 'JBSWY3DPEHPK3PXP'
const URI = `otpauth://totp/Cognitive%20Systems%3Aadmin?secret=${SECRET}&issuer=Cognitive%20Systems&algorithm=SHA1&digits=6&period=30`
const CODES = ['AAAAA-AAAAA', 'BBBBB-BBBBB', 'CCCCC-CCCCC', 'DDDDD-DDDDD', 'EEEEE-EEEEE',
  'FFFFF-FFFFF', 'GGGGG-GGGGG', 'HHHHH-HHHHH', 'IIIII-IIIII', 'JJJJJ-JJJJJ']

test('once a factor is on the password-only note is gone', async () => {
  stubFetch(routes('example.com', { 'GET /api/auth/totp': totp(true) }))
  open()
  expect(await screen.findByText('Recovery codes left')).toBeInTheDocument()
  expect(screen.queryByText(PASSWORD_ONLY_NOTE)).not.toBeInTheDocument()
})

test('enrolling shows the QR and the secret, confirms with a code, and hands out the ten codes once', async () => {
  const setItem = vi.spyOn(Storage.prototype, 'setItem')
  // Confirm turns the factor on: its reload must not pre-empt the once-only codes with the "on" panel.
  let on = false
  const f = stubFetch(routes(null, {
    'GET /api/auth/totp': () => totp(on),
    'POST /api/auth/totp/enroll': res({ secret: SECRET, otpauth_uri: URI }),
    'POST /api/auth/totp/confirm': () => { on = true; return res({ recovery_codes: CODES }) },
  }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Set up two-factor authentication' }))
  expect(await screen.findByRole('img', { name: 'QR code for your authenticator app' })).toBeInTheDocument()
  expect(screen.getByTestId('totp-secret')).toHaveTextContent(SECRET)
  await userEvent.type(screen.getByLabelText('Code'), '123456')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
  expect(await screen.findByText(/Save these ten recovery codes/)).toBeInTheDocument()
  expect(screen.getAllByTestId('recovery-code').map((n) => n.textContent)).toEqual(CODES)
  expect(screen.getByRole('button', { name: 'Download codes' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/auth/totp/enroll')).toBeDefined()
  expect(JSON.parse(sent(f, 'POST /api/auth/totp/confirm')!.body as string)).toEqual({ code: '123456' })
  // The secret and the codes never reach browser storage: they live in component state only.
  expect(setItem).not.toHaveBeenCalled()
  // The codes stay until the operator ticks that they were saved.
  expect(screen.getByRole('button', { name: 'Finish' })).toBeDisabled()
  await userEvent.click(screen.getByRole('checkbox', { name: 'I saved these recovery codes' }))
  await userEvent.click(screen.getByRole('button', { name: 'Finish' }))
  await waitFor(() => expect(screen.queryAllByTestId('recovery-code')).toHaveLength(0))
})

test('turning the factor off asks for re-auth and retries the DELETE', async () => {
  let deletes = 0
  stubFetch(routes(null, {
    'GET /api/auth/totp': totp(true),
    'DELETE /api/auth/totp': () => (++deletes === 1
      ? res({ code: 'reauth_required', message: 'confirm' }, 403)
      : res(undefined, 204)),
  }))
  configureClient({ onUnauthorized: vi.fn(), requestReauth: async () => true })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Turn off two-factor authentication' }))
  await waitFor(() => expect(deletes).toBe(2))
})

// The 422 names the field it is about; the message belongs at that field, not only in the generic line under the form.
test('a 422 on the sessions form shows its message at the field it names and marks only that field invalid', async () => {
  stubFetch(routes(null, {
    'PUT /api/settings/auth': res({
      code: 'validation_error', message: 'invalid auth settings',
      detail: { errors: [{ loc: ['body', 'session_idle'], msg: 'must not be longer than the session lifetime', type: 'value_error' }] },
    }, 422),
  }))
  open()
  const idle = await screen.findByLabelText('Idle timeout (hours)')
  await userEvent.clear(idle)
  await userEvent.type(idle, '9999')
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByText('must not be longer than the session lifetime')).toBeInTheDocument()
  expect(idle).toHaveAttribute('aria-invalid', 'true')
  expect(idle).toHaveAccessibleDescription(/must not be longer than the session lifetime/)
  expect(screen.getByLabelText('Session lifetime (hours)')).not.toHaveAttribute('aria-invalid')
  expect(screen.getByText('invalid auth settings')).toBeInTheDocument()
})

test('Save on the sessions form is busy while the request is out, so a double click saves once', async () => {
  const put = held(group({}))
  const f = stubFetch(routes(null, { 'PUT /api/settings/auth': put.route }))
  open()
  await userEvent.clear(await screen.findByLabelText('Idle timeout (hours)'))
  await userEvent.type(screen.getByLabelText('Idle timeout (hours)'), '12')
  await userEvent.dblClick(screen.getByRole('button', { name: 'Save' }))
  expect(sentCount(f, 'PUT /api/settings/auth')).toBe(1)
  expect(screen.getByRole('button', { name: 'Save' })).toHaveAttribute('aria-busy', 'true')
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  await put.answer()
  expect(await screen.findByText('Saved.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute('aria-busy')
})
