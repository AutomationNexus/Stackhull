import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { configureClient } from '../../api/client'
import { fromSuffix, prefix64 } from '../../components/dns/v6'
import { res, sent, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { Dns } from './Dns'

// Fixtures use example.com, 2001:db8:: and RFC 1918 only.
beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => { vi.unstubAllGlobals(); configureClient({ onUnauthorized: () => {}, requestReauth: async () => false }) })

const status = (o: object = {}) => ({
  mode: 'review', domain_set: true, zone_known: true, cloudflare_configured: true,
  last_run: { status: 'ok', at: '2026-11-20T10:00:00Z', reason: '', counts: {} },
  facts: { public_v4: { value: '198.51.100.7', fresh: true, stale: false, at: null }, host_v6: '2001:db8:1:2::5', host_v6_prefix: '2001:db8:1:2::/64', dnssec: 'active',
    nat4: [{ port: 443, proto: 'tcp', state: 'ok' }, { port: 25, proto: 'tcp', state: 'unknown' }] },
  pending: 1, ...o,
})
const rec = (o: object = {}) => ({ type: 'AAAA', name: 'plex.example.com', content: '2001:db8:1:2::10', ttl: 300, priority: null,
  data: null, owner: 'cs', source: 'app:plex', ...o })
const item = (o: object = {}) => ({ id: 'i1', class: 'auto', action: 'create', record: rec(), live_id: null, reason: 'create', ...o })
const plan = { fresh: false, at: '2026-11-20T10:00:00Z', counts: { kept: 4 }, notes: [], items: [
  item(), item({ id: 'i2', class: 'review', action: 'delete', record: rec({ type: 'A', name: 'old.example.com', content: '198.51.100.9', owner: 'foreign' }) }),
] }
const pending = (o: object = {}) => ({ id: 7, action: 'delete', item: 'i2', record: rec({ type: 'A', name: 'old.example.com', content: '198.51.100.9', owner: 'foreign' }),
  live: null, reason: 'a record Stackhull does not own', created_at: 'x', ...o })
const manual = (o: object = {}) => ({ id: 3, name: 'nas', kind: 'host', v6_suffix: '::20', v4_mode: 'none', v4_fixed: null, lan_addr: null,
  value: null, priority: null, enabled: true, created_at: 'x', updated_at: 'x', ...o })
const backup = { id: 9, taken_at: '2026-11-19T01:00:00Z', reason: 'before apply', record_count: 12 }

const base = (extra: Record<string, unknown> = {}) => ({
  'GET /api/dns/status': res(status()),
  'GET /api/dns/token/verify': res({ valid: true, zone_found: true }),
  'GET /api/dns/plan': res(plan),
  'GET /api/dns/pending': res([pending()]),
  'GET /api/dns/manual': res([manual()]),
  'GET /api/dns/backups': res([backup]),
  'GET /api/settings/dns': res({ mode: 'review', lan_rewrites: false }),
  ...extra,
}) as Parameters<typeof stubFetch>[0]
const open = () => renderAt(<Dns />, '/settings/dns')
const body = (f: ReturnType<typeof stubFetch>, key: string) => JSON.parse(sent(f, key)!.body as string)

test('renders the mode, token, facts and records', async () => {
  stubFetch(base())
  open()
  expect(await screen.findByRole('button', { name: 'Review', pressed: true })).toBeInTheDocument()
  expect(await screen.findByText('zone found')).toBeInTheDocument()
  expect(screen.getByText('198.51.100.7')).toBeInTheDocument()
  expect(screen.getByText('2001:db8:1:2::/64')).toBeInTheDocument()
  expect(screen.getByText('active')).toBeInTheDocument()
  expect(screen.getByText('443/tcp ok')).toBeInTheDocument()
  expect(screen.getByText('25/tcp unknown')).toBeInTheDocument()
  const table = await screen.findByRole('table', { name: 'DNS records' })
  expect(within(table).getByText('plex.example.com')).toBeInTheDocument()
  expect(within(table).getByText('will create')).toBeInTheDocument()
  expect(within(table).getByText('waits for review')).toBeInTheDocument()
  expect(within(table).getByText('not Stackhull')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: /Domain & certs/ })).toHaveAttribute('href', '/settings/domain')
})

test('the owner filter narrows the records and a fresh preview asks for fresh=true', async () => {
  const f = stubFetch(base({ 'GET /api/dns/plan?fresh=true': res({ ...plan, fresh: true, items: [item({ id: 'z', record: rec({ name: 'fresh.example.com' }) })] }) }))
  open()
  const table = await screen.findByRole('table', { name: 'DNS records' })
  await userEvent.selectOptions(screen.getByLabelText('Owner'), 'foreign')
  expect(within(table).queryByText('plex.example.com')).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Preview fresh plan' }))
  expect(await screen.findByText(/A fresh preview \(nothing was written\)/)).toBeInTheDocument()
  expect(sent(f, 'GET /api/dns/plan?fresh=true')).toBeDefined()
})

test('while DNS is off the page makes no Cloudflare call: no token check, Preview and Import disabled', async () => {
  const f = stubFetch(base({ 'GET /api/dns/status': res(status({ mode: 'off' })) }))
  open()
  expect(await screen.findByRole('button', { name: 'Off', pressed: true })).toBeInTheDocument()
  expect(screen.getByText(/Stackhull makes no Cloudflare call/)).toBeInTheDocument()
  expect(await screen.findByRole('table', { name: 'DNS records' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Preview fresh plan' })).toBeDisabled()
  await userEvent.click(screen.getByRole('tab', { name: 'Import' }))
  expect(screen.getByRole('button', { name: 'Import existing zone' })).toBeDisabled()
  // One explanation only: the page-level off note, not a copy inside each panel (v1.5 M1).
  expect(screen.queryByText(/switch the mode to Review first, then import/)).toBeNull()
  expect(screen.queryByText('zone found')).toBeNull()
  expect(sent(f, 'GET /api/dns/token/verify')).toBeUndefined()
  expect(f.mock.calls.some((c) => String(c[0]).includes('fresh=true') || String(c[0]) === '/api/dns/import')).toBe(false)
})

test('the server prefix is shown as sent and DNSSEC inactive is a warning', async () => {
  stubFetch(base({ 'GET /api/dns/status': res(status({ facts: { ...status().facts, host_v6_prefix: '2001:db8:ffff::/64', dnssec: 'inactive' } })) }))
  open()
  expect(await screen.findByText('2001:db8:ffff::/64')).toBeInTheDocument()
  expect(screen.getByText('inactive')).toBeInTheDocument()
})

test('Show records already in sync asks for include_kept and lists the in-sync rows', async () => {
  const synced = item({ id: 'k1', class: 'kept', action: 'keep', record: rec({ name: 'same.example.com' }), live_id: 'r9', reason: 'in sync' })
  const f = stubFetch(base({ 'GET /api/dns/plan?include_kept=true': res({ ...plan, items: [...plan.items, synced] }) }))
  open()
  const table = await screen.findByRole('table', { name: 'DNS records' })
  expect(within(table).queryByText('same.example.com')).toBeNull()
  await userEvent.click(screen.getByLabelText('Show records already in sync'))
  expect(await screen.findByText('same.example.com')).toBeInTheDocument()
  expect(within(screen.getByRole('table', { name: 'DNS records' })).getByText('in sync')).toBeInTheDocument()
  expect(sent(f, 'GET /api/dns/plan?include_kept=true')).toBeDefined()
})

test('off shows the facts and a note, and Run now is disabled', async () => {
  stubFetch(base({ 'GET /api/dns/status': res(status({ mode: 'off' })) }))
  open()
  expect(await screen.findByText(/DNS is off: Stackhull makes no Cloudflare call/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Run now' })).toBeDisabled()
  expect(screen.getByText('198.51.100.7')).toBeInTheDocument()
})

test('switching to auto asks first and then patches the dns group', async () => {
  const f = stubFetch(base({ 'PUT /api/settings/dns': res({}) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Auto' }))
  expect(screen.getByRole('alertdialog')).toHaveTextContent('deletes and changes to records it does not own still wait for you')
  expect(sent(f, 'PUT /api/settings/dns')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Switch to auto' }))
  expect(body(f, 'PUT /api/settings/dns')).toEqual({ mode: 'auto' })
})

test('LAN rewrites is off by default, explains the scope and the switch sends lan_rewrites', async () => {
  let on = false
  const f = stubFetch(base({
    'GET /api/settings/dns': (() => res({ mode: 'review', lan_rewrites: on })) as never,
    'PUT /api/settings/dns': ((init: RequestInit) => { on = JSON.parse(init.body as string).lan_rewrites; return res({}) }) as never,
  }))
  open()
  const box = await screen.findByRole('checkbox', { name: 'LAN rewrites' })
  expect(box).not.toBeChecked()
  expect(screen.getByText(/remote AdGuard clients \(DoT, DoQ, DoH\) keep the public answers/)).toBeInTheDocument()
  await userEvent.click(box)
  expect(body(f, 'PUT /api/settings/dns')).toEqual({ lan_rewrites: true })
  await vi.waitFor(() => expect(screen.getByRole('checkbox', { name: 'LAN rewrites' })).toBeChecked())
})

test('switching to off needs no confirmation and Run now queues the job', async () => {
  const f = stubFetch(base({ 'PUT /api/settings/dns': res({}), 'POST /api/dns/run': res({ job_id: 5 }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Run now' }))
  expect(sent(f, 'POST /api/dns/run')).toBeDefined()
  await userEvent.click(screen.getByRole('button', { name: 'Off' }))
  expect(body(f, 'PUT /api/settings/dns')).toEqual({ mode: 'off' })
})

test('approve is retried after the re-auth dialog and then succeeds', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  let calls = 0
  const f = stubFetch(base({ 'POST /api/dns/pending/apply': () => {
    calls += 1
    return calls === 1 ? res({ code: 'reauth_required', message: 'confirm your password' }, 403)
      : res({ status: 'ok', reason: '', applied: 1, failed: 0, skipped: 0, backup_id: 2 })
  } }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: /^Review/ }))
  await userEvent.click(await screen.findByLabelText('Select delete old.example.com'))
  await userEvent.click(screen.getByRole('button', { name: 'Approve selected' }))
  expect(await screen.findByText('Approved: 1 applied, 0 failed, 0 skipped.')).toBeInTheDocument()
  expect(requestReauth).toHaveBeenCalledTimes(1)
  expect(calls).toBe(2)
  expect(body(f, 'POST /api/dns/pending/apply')).toEqual({ ids: [7] })
})

test('reject posts the selected ids', async () => {
  const f = stubFetch(base({ 'POST /api/dns/pending/reject': res({ rejected: 1 }) }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: /^Review/ }))
  await userEvent.click(await screen.findByLabelText('Select delete old.example.com'))
  await userEvent.click(screen.getByRole('button', { name: 'Reject selected' }))
  expect(await screen.findByText('Rejected 1.')).toBeInTheDocument()
  expect(body(f, 'POST /api/dns/pending/reject')).toEqual({ ids: [7] })
})

test('a manual host row shows a live preview from the /64 and a 422 shows inline', async () => {
  const f = stubFetch(base({ 'POST /api/dns/manual': res({ code: 'validation_error', message: 'invalid manual DNS row',
    detail: { errors: [{ loc: ['body', 'v6_suffix'], msg: 'v6_suffix must be an interface id starting with ::', type: 'value_error' }] } }, 422) }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: 'Manual' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Add manual record' }))
  const form = screen.getByRole('form', { name: 'Add manual record' })
  await userEvent.type(within(form).getByLabelText('Name'), 'media')
  await userEvent.type(within(form).getByLabelText('IPv6 suffix'), '::10')
  expect(within(form).getByRole('status')).toHaveTextContent('AAAA 2001:db8:1:2::10')
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }))
  expect(await within(form).findByText('v6_suffix must be an interface id starting with ::')).toBeInTheDocument()
  expect(body(f, 'POST /api/dns/manual')).toMatchObject({ name: 'media', kind: 'host', v6_suffix: '::10', v4_mode: 'none', enabled: true })
})

// WP-205 S1/S2: the dns settings group and manual rows need a recent re-auth; the shared client retries once.
const reauthOnce = (ok: unknown, status = 200) => {
  let calls = 0
  const fn = () => { calls += 1; return calls === 1 ? res({ code: 'reauth_required', message: 'confirm your password' }, 403) : res(ok, status) }
  return Object.assign(fn, { count: () => calls })
}

test('a mode change is retried after the re-auth dialog', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  const put = reauthOnce({})
  const f = stubFetch(base({ 'PUT /api/settings/dns': put }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Off' }))
  await vi.waitFor(() => expect(put.count()).toBe(2))
  expect(requestReauth).toHaveBeenCalledTimes(1)
  expect(body(f, 'PUT /api/settings/dns')).toEqual({ mode: 'off' })
})

test('saving a manual row is retried after the re-auth dialog', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  const post = reauthOnce(manual({ id: 4, name: 'media', v6_suffix: '::10' }), 201)
  stubFetch(base({ 'POST /api/dns/manual': post }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: 'Manual' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Add manual record' }))
  const form = screen.getByRole('form', { name: 'Add manual record' })
  await userEvent.type(within(form).getByLabelText('Name'), 'media')
  await userEvent.type(within(form).getByLabelText('IPv6 suffix'), '::10')
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(post.count()).toBe(2))
  expect(requestReauth).toHaveBeenCalledTimes(1)
  expect(screen.queryByText('confirm your password')).not.toBeInTheDocument()
})

test('a non-host row takes a value and a priority, and a row can be removed', async () => {
  const f = stubFetch(base({ 'POST /api/dns/manual': res(manual({ kind: 'mx' }), 201), 'DELETE /api/dns/manual/3': res(null, 204) }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: 'Manual' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Add manual record' }))
  const form = screen.getByRole('form', { name: 'Add manual record' })
  await userEvent.selectOptions(within(form).getByLabelText('Kind'), 'mx')
  await userEvent.type(within(form).getByLabelText('Name'), '@')
  await userEvent.type(within(form).getByLabelText('Value'), 'mail.example.com')
  await userEvent.type(within(form).getByLabelText('Priority'), '10')
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(sent(f, 'POST /api/dns/manual')).toBeDefined())
  expect(body(f, 'POST /api/dns/manual')).toMatchObject({ name: '@', kind: 'mx', value: 'mail.example.com', priority: 10 })
  await userEvent.click(screen.getByRole('button', { name: 'Remove nas' }))
  await vi.waitFor(() => expect(sent(f, 'DELETE /api/dns/manual/3')).toBeDefined())
})

test('import shows proposals and accepts the selected suggestions', async () => {
  const f = stubFetch(base({
    'POST /api/dns/import': res({ adopt: [], queued: 2, notes: [], counts: {}, records: [], suggestions: [
      { id: 's1', name: 'nas', kind: 'host', v6_suffix: '::20', note: 'found AAAA', live_ids: ['a'] },
      { id: 's2', name: 'wiki', kind: 'cname', value: 'nas.example.com', live_ids: ['b'] },
    ] }),
    'POST /api/dns/import/accept': res([manual()], 200),
  }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: 'Import' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Import existing zone' }))
  expect(await screen.findByText(/2 adopt proposals went to the review queue/)).toBeInTheDocument()
  expect(screen.getAllByText(/still pass through review/).length).toBeGreaterThan(0)
  await userEvent.click(screen.getByLabelText('Suggest wiki'))
  await userEvent.click(screen.getByRole('button', { name: 'Accept selected' }))
  expect(await screen.findByText(/1 manual rows created/)).toBeInTheDocument()
  expect(body(f, 'POST /api/dns/import/accept')).toEqual({ ids: ['s2'] })
})

test('restore: the write-cap refusal offers Restore anyway, which sends force', async () => {
  let calls = 0
  const f = stubFetch(base({ 'POST /api/dns/backups/9/restore': () => {
    calls += 1
    return calls === 1 ? res({ code: 'conflict', message: 'dns: restore would write 30 records, over the cap of 20', detail: { status: 'refused' } }, 409)
      : res({ status: 'ok', reason: '', applied: 12, failed: 0, skipped: 0, backup_id: 10 })
  } }))
  open()
  await userEvent.click(await screen.findByRole('tab', { name: 'Backups' }))
  await userEvent.click(await screen.findByRole('button', { name: /^Restore 2026-11-19/ }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm restore' }))
  expect(await screen.findByText(/over the cap of 20/)).toBeInTheDocument()
  expect(JSON.parse(f.mock.calls.find((c) => c[0] === '/api/dns/backups/9/restore')![1]!.body as string)).toEqual({})
  await userEvent.click(screen.getByRole('button', { name: 'Restore anyway' }))
  expect(await screen.findByText('Restored: 12 applied, 0 failed, 0 skipped.')).toBeInTheDocument()
  expect(body(f, 'POST /api/dns/backups/9/restore')).toEqual({})
  expect(f.mock.calls.filter((c) => c[0] === '/api/dns/backups/9/restore').map((c) => JSON.parse(c[1]!.body as string))).toEqual([{}, { force: true }])
})

test('no domain and no token are explained', async () => {
  stubFetch(base({ 'GET /api/dns/status': res(status({ domain_set: false, cloudflare_configured: false, last_run: null })) }))
  open()
  expect(await screen.findByText('No domain is set yet. DNS needs one first.')).toBeInTheDocument()
  expect(screen.getByText('not stored')).toBeInTheDocument()
  expect(screen.getByText('never', { exact: false })).toBeInTheDocument()
})

test('the page is one tablist with Plan selected, and each tab labels its panel', async () => {
  stubFetch(base())
  open()
  expect(await screen.findByRole('tablist', { name: 'DNS sections' })).toBeInTheDocument()
  const plan = await screen.findByRole('tab', { name: 'Plan' })
  expect(plan).toHaveAttribute('aria-selected', 'true')
  expect(plan).toHaveAttribute('id', 'dns-tab-plan')
  expect(await screen.findByRole('tabpanel', { name: 'Plan' })).toBeInTheDocument()
  expect(screen.getByRole('tab', { name: /^Review/ })).toHaveAttribute('aria-selected', 'false')
  // Inactive panels stay mounted (state survives) but leave the accessibility tree.
  expect(screen.queryByRole('tabpanel', { name: 'Manual' })).toBeNull()
  expect(document.getElementById('dns-panel-manual')).not.toBeNull()
  expect((document.getElementById('dns-panel-manual') as HTMLElement).hidden).toBe(true)
})

test('the Review tab carries the pending count from the status call', async () => {
  stubFetch(base())
  open()
  const review = await screen.findByRole('tab', { name: /^Review/ })
  expect(within(review).getByText('1')).toBeInTheDocument()
})

test('the Review tab has no count when nothing waits', async () => {
  stubFetch(base({ 'GET /api/dns/status': res(status({ pending: 0 })) }))
  open()
  const review = await screen.findByRole('tab', { name: 'Review' })
  expect(within(review).queryByText('0')).toBeNull()
})

test('a manual draft survives a visit to another tab', async () => {
  stubFetch(base())
  open()
  await userEvent.click(await screen.findByRole('tab', { name: 'Manual' }))
  await userEvent.click(screen.getByRole('button', { name: 'Add manual record' }))
  let form = screen.getByRole('form', { name: 'Add manual record' })
  await userEvent.type(within(form).getByLabelText('Name'), 'keep me')
  await userEvent.click(screen.getByRole('tab', { name: 'Backups' }))
  expect(screen.queryByRole('form', { name: 'Add manual record' })).toBeNull()
  await userEvent.click(screen.getByRole('tab', { name: 'Manual' }))
  form = screen.getByRole('form', { name: 'Add manual record' })
  expect(within(form).getByLabelText('Name')).toHaveValue('keep me')
})

test('the v6 helpers compute the /64 and the suffix address', () => {
  expect(prefix64('2001:db8:1:2:aaaa:bbbb:cccc:dddd')).toBe('2001:db8:1:2::/64')
  expect(prefix64('nope')).toBeNull()
  expect(fromSuffix('2001:db8:1:2::5', '::1:2')).toBe('2001:db8:1:2::1:2')
  expect(fromSuffix('2001:db8:1:2::5', '10')).toBeNull()
})
