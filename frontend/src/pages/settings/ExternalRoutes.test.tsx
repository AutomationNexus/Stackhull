import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { held, res, sent, sentCount, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { ExternalRoutes } from './ExternalRoutes'

beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => vi.unstubAllGlobals())

const row = (o: object) => ({ host: 'nas', fqdn: 'nas.example.com', backend_url: 'https://192.168.1.20:8443', tls_verify: false,
  auth: 'sso', enabled: true, source: 'operator', pending: false, conflict: null, ...o })
const open = () => renderAt(<ExternalRoutes />, '/settings/external-routes')
const body = (f: ReturnType<typeof stubFetch>, key: string) => JSON.parse(sent(f, key)!.body as string)
const LIST = 'GET /api/edge/external-routes'
const POST = 'POST /api/edge/external-routes'

async function fillAndSave(backend: string) {
  await userEvent.click(await screen.findByRole('button', { name: 'Add route' }))
  await userEvent.type(screen.getByLabelText('Host label'), 'nas')
  await userEvent.type(screen.getByLabelText('Backend URL'), backend)
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
}

test('the table shows host, login badge, source, conflict and the pending host', async () => {
  stubFetch({ [LIST]: res([
    row({}),
    row({ host: 'old', fqdn: null, pending: true, auth: 'none', source: 'migrate', backend_url: 'http://192.168.1.21', conflict: 'app plex' }),
  ]) })
  open()
  expect(await screen.findByText('nas.example.com')).toBeInTheDocument()
  expect(screen.getByText('SSO')).toBeInTheDocument()
  expect(screen.getByText('no StackHull login')).toBeInTheDocument()
  expect(screen.getByText('pending: set a domain')).toBeInTheDocument()
  expect(screen.getByText('conflict: app plex')).toBeInTheDocument()
  expect(screen.getByText('imported from v1')).toBeInTheDocument()
})

test('adding defaults to SSO and the TLS checkbox shows only for https', async () => {
  const f = stubFetch({ [LIST]: res([]), [POST]: res(row({}), 201) })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Add route' }))
  await userEvent.type(screen.getByLabelText('Backend URL'), 'http://192.168.1.20:8080')
  expect(screen.queryByLabelText('Verify the backend certificate')).not.toBeInTheDocument()
  await userEvent.type(screen.getByLabelText('Host label'), 'nas')
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(body(f, POST)).toEqual({ host: 'nas', backend_url: 'http://192.168.1.20:8080', tls_verify: true, auth: 'sso' })
})

test('a 409 shows on the host field', async () => {
  stubFetch({ [LIST]: res([]), [POST]: res({ code: 'conflict', message: 'host nas is taken', detail: { field: 'host' } }, 409) })
  open()
  await fillAndSave('http://192.168.1.20')
  expect(await screen.findByText('host nas is taken')).toBeInTheDocument()
})

test('a 422 names the backend field', async () => {
  stubFetch({ [LIST]: res([]), [POST]: res({ code: 'validation_error', message: 'invalid',
    detail: { errors: [{ loc: ['body', 'backend_url'], msg: 'loopback is refused', type: 'value_error' }] } }, 422) })
  open()
  await fillAndSave('http://127.0.0.1')
  expect(await screen.findByText('loopback is refused')).toBeInTheDocument()
})

test('the enabled switch sends a partial update and delete asks first', async () => {
  const f = stubFetch({ [LIST]: res([row({})]), 'PUT /api/edge/external-routes/nas': res(row({ enabled: false })),
    'DELETE /api/edge/external-routes/nas': res(null, 204) })
  open()
  await userEvent.click(await screen.findByLabelText('Enabled nas'))
  expect(body(f, 'PUT /api/edge/external-routes/nas')).toEqual({ enabled: false })
  await userEvent.click(screen.getByRole('button', { name: 'Delete nas' }))
  expect(sent(f, 'DELETE /api/edge/external-routes/nas')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm delete' }))
  expect(sent(f, 'DELETE /api/edge/external-routes/nas')).toBeDefined()
})

test('Save is busy while the request is out, so a double click saves once', async () => {
  const post = held(res(row({}), 201))
  const f = stubFetch({ [LIST]: res([]), [POST]: post.route })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Add route' }))
  await userEvent.type(screen.getByLabelText('Host label'), 'nas')
  await userEvent.type(screen.getByLabelText('Backend URL'), 'http://192.168.1.20:8080')
  await userEvent.dblClick(screen.getByRole('button', { name: 'Save' }))
  expect(sentCount(f, POST)).toBe(1)
  expect(screen.getByRole('button', { name: 'Save' })).toHaveAttribute('aria-busy', 'true')
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  await post.answer()
  expect(await screen.findByRole('button', { name: 'Add route' })).toBeInTheDocument()
})
