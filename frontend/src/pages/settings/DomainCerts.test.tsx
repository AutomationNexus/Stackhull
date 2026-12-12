import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { emitOn } from '../../test/stepProps'
import { NAV } from '../../nav'
import { DomainCerts } from './DomainCerts'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => vi.unstubAllGlobals())

const cert = (over = {}) => ({
  name: 'default', names: ['cs.example.com'], challenge: 'http01', issuer: 'Staging CA', staging: true,
  serial: '01', not_after: '2027-01-10T00:00:00Z', days_left: 87, version: 2, status: 'active', last_error: null, ...over,
})
const routes = (certs = [cert()], backoff = false) => ({
  'GET /api/settings/edge': res({ values: { domain: 'example.com', domain_skipped: false, http_port: 80, https_port: 443, panel_host: 'cs' }, read_only: [] }),
  'GET /api/settings/certs': res({ values: { challenge: 'http01', email: 'a@example.com', staging: true, wildcard: false, consumers: [] }, read_only: [] }),
  'GET /api/certs/status': res({ certs: [{ name: 'default', needs_issue: false, reason: null, backoff }], last_check: null, next_check: null, cloudflare_set: false }),
  'GET /api/certs': res(certs),
})

test('the Traefik dashboard toggle is off by default, says it restarts Traefik and links External routes', async () => {
  const f = stubFetch({ ...routes(), 'PUT /api/settings/edge': res({}) })
  renderAt(<DomainCerts />, '/settings/domain')
  const box = await screen.findByRole('checkbox', { name: 'Traefik dashboard' })
  expect(box).not.toBeChecked()
  expect(box).toBeEnabled()
  expect(box).toHaveAccessibleDescription(/https:\/\/traefik\.example\.com.*restarts Traefik once/)
  expect(screen.getByRole('link', { name: 'External routes' })).toHaveAttribute('href', '/settings/external-routes')
  await userEvent.click(box)
  await waitFor(() => expect(box).toBeChecked())
  expect(JSON.parse(sent(f, 'PUT /api/settings/edge')?.body as string)).toEqual({ traefik_dashboard: true })
})

test('without a domain the Traefik dashboard toggle is disabled and says it needs one', async () => {
  stubFetch({
    ...routes(),
    'GET /api/settings/edge': res({ values: { domain: null, domain_skipped: true, http_port: 80, https_port: 443, panel_host: 'cs', traefik_dashboard: false }, read_only: [] }),
  })
  renderAt(<DomainCerts />, '/settings/domain')
  const box = await screen.findByRole('checkbox', { name: 'Traefik dashboard' })
  expect(box).toBeDisabled()
  expect(box).toHaveAccessibleDescription(/Needs a domain/)
})

test('the nav has a Domain & certs entry', () => {
  expect(NAV).toContainEqual({ path: '/settings/domain', label: 'Domain & certs', section: 'Networking' })
})

test('the page lists a certificate with a Staging badge, expiry and days left', async () => {
  stubFetch(routes())
  renderAt(<DomainCerts />, '/settings/domain')
  const list = await screen.findByRole('list', { name: 'Certificates' })
  await waitFor(() => expect(list).toHaveTextContent('Staging'))
  expect(list).toHaveTextContent('expires 2027-01-10 (87 days left)')
  expect(list).toHaveTextContent('status active')
  expect(await screen.findByLabelText('Domain')).toHaveValue('example.com')
})

test('with no named certificate the Certificates panel says so', async () => {
  stubFetch(routes([]))
  renderAt(<DomainCerts />, '/settings/domain')
  expect(await screen.findByText('No named certificates yet.')).toBeVisible()
})

test('a failed certificate shows its error and the retry backoff', async () => {
  stubFetch(routes([cert({ status: 'failed', last_error: 'dns: no A record' })], true))
  renderAt(<DomainCerts />, '/settings/domain')
  expect(await screen.findByText(/dns: no A record/)).toBeInTheDocument()
  expect(await screen.findByText(/retrying after 24 h/)).toBeInTheDocument()
})

test('Issue now runs the job and reloads the list; Save sends the settings with the CSRF token', async () => {
  const f = stubFetch({
    ...routes(),
    'POST /api/certs/issue': res({ job_id: 9 }, 202),
    'PUT /api/settings/edge': res({}),
    'PUT /api/settings/certs': res({}),
  })
  const es = stubEventSource()
  renderAt(<DomainCerts />, '/settings/domain')
  await userEvent.click(await screen.findByRole('button', { name: 'Issue now' }))
  await screen.findByRole('region', { name: 'Job 9' })
  expect(sent(f, 'POST /api/certs/issue')?.headers['X-CSRF-Token']).toBe('tok')
  const before = f.mock.calls.filter((c) => c[0] === '/api/certs').length
  await emitOn(es, 0, { type: 'status', status: 'succeeded' })
  await waitFor(() => expect(f.mock.calls.filter((c) => c[0] === '/api/certs').length).toBe(before + 1))
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByText('Saved.')).toBeInTheDocument()
  expect(sent(f, 'PUT /api/settings/certs')?.headers['X-CSRF-Token']).toBe('tok')
})

test('Renew queues a job and disables the job buttons while it runs; a not-due answer shows its message', async () => {
  const f = stubFetch({
    ...routes(),
    'POST /api/certs/default/renew': (init) => (JSON.parse((init.body as string) ?? '{}').force
      ? res({ job_id: 4, message: 'forced' }, 202) : res({ job_id: null, message: 'not due (87 days left)' })),
  })
  renderAt(<DomainCerts />, '/settings/domain')
  await userEvent.click(await screen.findByRole('button', { name: 'Renew default' }))
  expect(await screen.findByText('not due (87 days left)')).toBeInTheDocument()
  expect(sent(f, 'POST /api/certs/default/renew')?.headers['X-CSRF-Token']).toBe('tok')
  expect(screen.queryByRole('region', { name: /Job/ })).toBeNull()
})

test('the page shows the DNS records to create for the saved domain', async () => {
  stubFetch(routes())
  renderAt(<DomainCerts />, '/settings/domain')
  const box = await screen.findByLabelText('DNS records to create')
  expect(box).toHaveTextContent('*.example.com')
})

// WP-62c: the multi-cert page. Fixtures are example.com only.
const media = (over = {}) => cert({
  name: 'media', names: ['*.media.example.com', 'media.example.com'], base_domain: 'media.example.com',
  wildcard: true, challenge: 'dns01_cloudflare', staging: false, ...over,
})
const multi = (certs = [cert(), media()]) => ({
  ...routes(certs),
  'GET /api/auth/session': res({ username: 'admin', reauth_valid_until: null, totp_enabled: false }),
  'GET /api/certs/assignments': res([{ app: 'jellyfin', url: 'https://jellyfin.media.example.com', cert: 'media' }]),
})

test('each certificate lists its own names, status and expiry', async () => {
  stubFetch(multi([cert(), media({ status: 'failed', not_after: null, days_left: null, last_error: 'acme: rate limited' })]))
  renderAt(<DomainCerts />, '/settings/domain')
  const list = await screen.findByRole('list', { name: 'Certificates' })
  await waitFor(() => expect(list).toHaveTextContent('*.media.example.com, media.example.com'))
  expect(list).toHaveTextContent('expires 2027-01-10 (87 days left)')
  expect(await screen.findByText('acme: rate limited')).toHaveAttribute('role', 'alert')
  expect(screen.getByRole('button', { name: 'Renew media' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Remove default' })).toBeInTheDocument()
})

test('Remove asks for the password first, then deletes and reloads the list', async () => {
  let certs = [cert(), media()]
  const f = stubFetch({
    ...multi(),
    'GET /api/certs': () => res(certs),
    'POST /api/auth/reauth': res({ reauth_valid_until: 'x' }),
    'DELETE /api/certs/media': () => { certs = [cert()]; return res(null, 204) },
  })
  renderAt(<DomainCerts />, '/settings/domain')
  await userEvent.click(await screen.findByRole('button', { name: 'Remove media' }))
  expect(sent(f, 'DELETE /api/certs/media')).toBeUndefined()
  await userEvent.type(screen.getByLabelText('Password', { selector: 'input' }), 'fake-pass-1')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm', hidden: true }))
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Remove media' })).toBeNull())
  expect(sent(f, 'DELETE /api/certs/media')?.headers['X-CSRF-Token']).toBe('tok')
})

test('a cancelled password prompt removes nothing', async () => {
  const f = stubFetch(multi())
  renderAt(<DomainCerts />, '/settings/domain')
  await userEvent.click(await screen.findByRole('button', { name: 'Remove media' }))
  await userEvent.click(screen.getByRole('button', { name: 'Cancel', hidden: true }))
  expect(screen.queryByLabelText('Password', { selector: 'input' })).toBeNull()
  expect(sent(f, 'DELETE /api/certs/media')).toBeUndefined()
})

test('the refusal to remove default is shown verbatim on that certificate', async () => {
  stubFetch({
    ...multi(),
    'POST /api/auth/reauth': res({ reauth_valid_until: 'x' }),
    'DELETE /api/certs/default': res({ code: 'conflict', message: 'default is reserved and cannot be removed' }, 409),
  })
  renderAt(<DomainCerts />, '/settings/domain')
  await userEvent.click(await screen.findByRole('button', { name: 'Remove default' }))
  await userEvent.type(screen.getByLabelText('Password', { selector: 'input' }), 'fake-pass-1')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm', hidden: true }))
  const alert = await screen.findByText('default is reserved and cannot be removed')
  expect(alert).toHaveAttribute('role', 'alert')
  expect(screen.getByRole('button', { name: 'Remove default' }).closest('li')).toContainElement(alert)
})

test('the App certificates table offers every certificate and assigns through the API', async () => {
  const f = stubFetch({ ...multi(), 'PUT /api/certs/assignments/jellyfin': res(null, 204) })
  renderAt(<DomainCerts />, '/settings/domain')
  const table = await screen.findByRole('table', { name: 'App certificates' })
  await waitFor(() => expect(table).toHaveTextContent('https://jellyfin.media.example.com'))
  const select = screen.getByRole('combobox', { name: 'Certificate for jellyfin' })
  await waitFor(() => expect(select).toHaveValue('media'))
  await userEvent.selectOptions(select, 'default')
  await waitFor(() => expect(sent(f, 'PUT /api/certs/assignments/jellyfin')).toBeDefined())
  expect(JSON.parse(sent(f, 'PUT /api/certs/assignments/jellyfin')!.body as string)).toEqual({ name: 'default' })
})

test('the raw TCP routes toggle is off by default and says what it does to the app', async () => {
  const f = stubFetch({ ...routes(), 'PUT /api/settings/edge': res({}) })
  renderAt(<DomainCerts />, '/settings/domain')
  const box = await screen.findByRole('checkbox', { name: 'Raw TCP routes' })
  expect(box).not.toBeChecked()
  expect(box).toBeEnabled()
  expect(box).toHaveAccessibleDescription(/no Stackhull sign-in.*own login.*restarts Traefik once/i)
  await userEvent.click(box)
  await waitFor(() => expect(box).toBeChecked())
  expect(JSON.parse(sent(f, 'PUT /api/settings/edge')?.body as string)).toEqual({ raw_tcp: true })
})

test('without a domain the raw TCP routes toggle is disabled and says it needs one', async () => {
  stubFetch({
    ...routes(),
    'GET /api/settings/edge': res({ values: { domain: null, domain_skipped: true, http_port: 80, https_port: 443, panel_host: 'cs', raw_tcp: false }, read_only: [] }),
  })
  renderAt(<DomainCerts />, '/settings/domain')
  const box = await screen.findByRole('checkbox', { name: 'Raw TCP routes' })
  expect(box).toBeDisabled()
  expect(box).toHaveAccessibleDescription(/Needs a domain/)
})
