import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { configureClient } from '../../api/client'
import { NAV } from '../../nav'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { Updates } from './Updates'

beforeEach(() => { document.cookie = 'cs_csrf=tok'; stubEventSource() })
afterEach(() => { vi.unstubAllGlobals(); configureClient({ onUnauthorized: () => {}, requestReauth: async () => false }) })

const row = (over = {}) => ({
  app: 'sonarr', container: 'main', image: 'registry.example.com/sonarr', tag: 'latest', current_digest: 'sha256:aaaaaaaaaaaaffff', available_digest: 'sha256:bbbbbbbbbbbbffff',
  checked_at: '2026-10-18T03:00:00Z', last_result: 'available', auto_update_app: true, auto_update_effective: true, follows_release: false,
  profile: 'notify', quarantined_until: null, held_digest: null,
  current_tag: 'latest', available_tag: null, available_version: null, bump: null, blocked_reason: null, skipped_tag: null,
  held_tag: null, tags_checked_at: null, tags_error: null, notice: null, ...over,
})
const policy = (reasons = {}) => res({
  values: { schedule: '6h', window: null, health_timeout: null, notify_only_default: false },
  read_only: Object.keys(reasons), read_only_reasons: reasons,
})
const routes = (rows: object[], rest = {}) => ({
  'GET /api/settings/updates': policy(), 'GET /api/updates': res(rows),
  'GET /api/activity?action=update.%2A&limit=20': res({ items: [] }),
  ...rest,
})
const open = () => renderAt(<Updates />, '/settings/updates')
const body = (f: ReturnType<typeof stubFetch>, key: string) => JSON.parse(sent(f, key)!.body as string)

test('the nav has an Updates entry', () => {
  expect(NAV).toContainEqual({ path: '/settings/updates', label: 'Updates', section: 'Settings' })
})

test('rows show shortened digests; a held row carries the hold note', async () => {
  stubFetch(routes([row(), row({ app: 'radarr', held_digest: 'sha256:cccc', quarantined_until: '2026-10-19T00:00:00Z' })]))
  open()
  const li = await screen.findByLabelText('sonarr main')
  expect(li).toHaveTextContent('current aaaaaaaaaaaa, available bbbbbbbbbbbb')
  expect(li).not.toHaveTextContent('rolled back by hand')
  const held = screen.getByLabelText('radarr main')
  expect(held).toHaveTextContent('rolled back by hand; only a manual update applies it')
  expect(held).toHaveTextContent('Quarantined until 2026-10-19T00:00:00Z.')
})

test('Check now queues the job and the buttons stay disabled while it runs', async () => {
  stubFetch(routes([row()], { 'POST /api/updates/check': res({ job_id: 4 }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Check now' }))
  expect(await screen.findByLabelText('Job 4')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Check now' })).toBeDisabled()
})

test('Apply sends the app; no available digest disables the row button', async () => {
  const f = stubFetch(routes([row(), row({ app: 'lidarr', available_digest: null })], { 'POST /api/updates/apply': res({ job_ids: [7] }, 202) }))
  open()
  expect(await screen.findByRole('button', { name: 'Apply lidarr' })).toBeDisabled()
  await userEvent.click(screen.getByRole('button', { name: 'Apply sonarr' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr' })
  expect(await screen.findByLabelText('Job 7')).toBeInTheDocument()
})

test('Apply all with nothing to update says so', async () => {
  const f = stubFetch(routes([row()], { 'POST /api/updates/apply': res({ job_ids: [] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply all' }))
  expect(await screen.findByText('Nothing to update.')).toBeInTheDocument()
  expect(body(f, 'POST /api/updates/apply')).toEqual({ all: true })
})

test('Apply all names the gated offers it left for a manual apply', async () => {
  stubFetch(routes([row()], { 'POST /api/updates/apply': res({ job_ids: [], skipped: [
    { app: 'sonarr', container: 'main', tag: '5.0.0', reason: 'major' },
    { app: 'radarr', container: 'main', tag: '6.1.0', reason: 'held' },
  ] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply all' }))
  expect(await screen.findByText(
    'Nothing to update. Not applied, apply by hand: sonarr 5.0.0 (a major update); radarr 6.1.0 (held).')).toBeInTheDocument()
})

// Phase 4: the per-app update profile reads as a badge on its row.
test('a row shows its update profile as a badge', async () => {
  stubFetch(routes([row({ profile: 'safe' }), row({ app: 'radarr', profile: 'pinned' })]))
  open()
  expect(within(await screen.findByLabelText('sonarr main')).getByText('safe auto')).toBeInTheDocument()
  expect(within(screen.getByLabelText('radarr main')).getByText('pinned')).toBeInTheDocument()
})

// The "apply all safe" preview: what it would take, gated offers, then the confirm POST.
const entry = (over = {}) => ({
  app: 'sonarr', container: 'main', image: 'registry.example.com/sonarr',
  current: '4.0.1', target: '4.0.2', version: '4.0.2', bump: 'patch', ...over,
})
const safePlan = (over = {}) => res({ entries: [], gated: [], health_timeout: null, window: null, ...over })
const gatedOffer = { app: 'radarr', container: 'main', tag: '6.1.0', reason: 'held' as const }

test('Apply all safe previews the plan, then POSTs { all, safe } and follows the jobs', async () => {
  const f = stubFetch(routes([row()], {
    'GET /api/updates/plan': safePlan({
      entries: [entry(), entry({ app: 'lidarr', container: 'main', current: '6.0.0', target: '6.0.1' })],
      gated: [gatedOffer],
    }),
    'POST /api/updates/apply': res({ job_ids: [11] }, 202),
  }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply all safe…' }))
  const preview = await screen.findByRole('region', { name: 'Apply all safe' })
  expect(preview).toHaveTextContent('sonarr main 4.0.1 → 4.0.2 (patch)')
  expect(preview).toHaveTextContent('lidarr main 6.0.0 → 6.0.1 (patch)')
  expect(preview).toHaveTextContent('2 safe updates ready to apply.')
  expect(preview).toHaveTextContent('Left for a manual apply: radarr 6.1.0 (held).')
  await userEvent.click(within(preview).getByRole('button', { name: 'Apply 2 safe updates' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ all: true, safe: true })
  expect(await screen.findByLabelText('Job 11')).toBeInTheDocument()
  expect(screen.queryByRole('region', { name: 'Apply all safe' })).toBeNull()
})

test('an empty safe plan says so and offers no confirm; Cancel closes the preview', async () => {
  stubFetch(routes([row()], { 'GET /api/updates/plan': safePlan() }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply all safe…' }))
  const preview = await screen.findByRole('region', { name: 'Apply all safe' })
  expect(preview).toHaveTextContent('Nothing is safe to apply right now.')
  expect(within(preview).queryByRole('button', { name: /^Apply \d+ safe update/ })).toBeNull()
  await userEvent.click(within(preview).getByRole('button', { name: 'Cancel' }))
  expect(screen.queryByRole('region', { name: 'Apply all safe' })).toBeNull()
})

test('a failed plan fetch shows the API message in the preview', async () => {
  stubFetch(routes([row()], { 'GET /api/updates/plan': res({ code: 'internal', message: 'the plan is unavailable' }, 500) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply all safe…' }))
  const preview = await screen.findByRole('region', { name: 'Apply all safe' })
  expect(within(preview).getByRole('alert')).toHaveTextContent('the plan is unavailable')
})

test('recent update activity lists ts, action, target and a short detail', async () => {
  const item = (over = {}) => ({
    id: 1, ts: '2026-12-01T03:04:05Z', actor: 'scheduler', action: 'update.applied', target: 'sonarr',
    detail: { container: 'main', tag: '4.0.2' }, ...over,
  })
  stubFetch(routes([row()], {
    'GET /api/activity?action=update.%2A&limit=20': res({ items: [item(), item({ id: 2, action: 'update.skipped', target: null })] }),
  }))
  open()
  const region = await screen.findByRole('region', { name: 'Recent update activity' })
  expect(region).toHaveTextContent('2026-12-01 03:04 UTC · update.applied · sonarr')
  expect(region).toHaveTextContent('container: main')
  expect(region).toHaveTextContent('tag: 4.0.2')
})

test('recent update activity shows an empty state', async () => {
  stubFetch(routes([row()]))
  open()
  expect(await screen.findByText('No update activity yet.')).toBeInTheDocument()
})

test('policy saves with nulls for empty fields and shows field errors at the field', async () => {
  const f = stubFetch(routes([], {
    'PUT /api/settings/updates': res({ code: 'validation_error', message: 'invalid updates settings', detail: { errors: [{ loc: ['window'], msg: 'bad window', type: 'value_error' }] } }, 422),
  }))
  open()
  await userEvent.type(await screen.findByLabelText(/Update window/), '99')
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByText('bad window')).toBeInTheDocument()
  expect(body(f, 'PUT /api/settings/updates')).toEqual({ schedule: '6h', window: '99', health_timeout: null, notify_only_default: false })
})

test('a read-only field is disabled with the API reason and not sent', async () => {
  const f = stubFetch({
    'GET /api/settings/updates': policy({ schedule: 'Set by the environment.' }),
    'GET /api/updates': res([]),
    'PUT /api/settings/updates': policy(),
  })
  open()
  expect(await screen.findByLabelText(/Check schedule/)).toBeDisabled()
  expect(screen.getByText('Set by the environment.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(body(f, 'PUT /api/settings/updates')).not.toHaveProperty('schedule')
})

test('Check now and Apply all sit in the update actions toolbar', async () => {
  stubFetch(routes([row()]))
  open()
  const bar = await screen.findByRole('toolbar', { name: 'Update actions' })
  expect(within(bar).getByRole('button', { name: 'Check now' })).toBeEnabled()
  expect(within(bar).getByRole('button', { name: 'Apply all' })).toBeEnabled()
})

const offer = (over = {}) => row({ current_tag: '4.0.1', available_tag: '4.0.2', available_version: '4.0.2', bump: 'patch', ...over })

test('a version offer reads current to available; patch is quiet and minor is blue', async () => {
  stubFetch(routes([offer(), offer({ app: 'radarr', bump: 'minor', available_tag: '4.1.0', available_version: '4.1.0' })]))
  open()
  const li = await screen.findByLabelText('sonarr main')
  expect(li).toHaveTextContent('4.0.1 → 4.0.2')
  expect(within(li).getByText('patch update')).not.toHaveAttribute('data-tone')
  expect(within(screen.getByLabelText('radarr main')).getByText('minor update')).toHaveAttribute('data-tone', 'info')
})

test('a major offer gets the warning badge', async () => {
  stubFetch(routes([offer({ bump: 'major' })]))
  open()
  expect(await screen.findByText('major update')).toHaveAttribute('data-tone', 'warn')
})

test('track and track_manual read join version track; track_manual is also manual only', async () => {
  stubFetch(routes([offer({ bump: 'track', current_tag: 'latest' }), offer({ app: 'radarr', bump: 'track_manual', current_tag: 'latest' })]))
  open()
  const auto = await screen.findByLabelText('sonarr main')
  expect(within(auto).getByText('join version track')).toBeInTheDocument()
  expect(within(auto).queryByText('manual only')).toBeNull()
  const manual = screen.getByLabelText('radarr main')
  expect(within(manual).getByText('join version track')).toBeInTheDocument()
  expect(within(manual).getByText('manual only')).toBeInTheDocument()
})

test('the blocked reason is an info line', async () => {
  stubFetch(routes([offer({ blocked_reason: 'version 4.0.2 is on the block list' })]))
  open()
  expect(await screen.findByText(
    'Blocked: version 4.0.2 is on the block list Update Stackhull; a release that handles this raises the tested version.',
  )).toHaveAttribute('role', 'note')
})

test.each([
  ['unidentified', 'versions are not identified'],
  ['truncated', 'only part of it was checked'],
  ['rate_limited', "couldn't check versions: rate limited"],
  ['series_mismatch', "couldn't check versions: version series mismatch"],
  ['registry_unreachable', "couldn't check versions: registry unreachable"],
])('tags_error %s is a muted line, never an alert', async (code, text) => {
  stubFetch(routes([row({ tags_error: code })]))
  open()
  const line = await screen.findByText(new RegExp(text))
  expect(line).toHaveClass('muted')
  expect(line).not.toHaveAttribute('role')
  expect(screen.queryByRole('alert')).toBeNull()
})

test('Skip this version posts the offered tag and reloads the rows', async () => {
  const f = stubFetch(routes([offer()], { 'POST /api/updates/sonarr/skip': res({ app: 'sonarr', skipped_tag: '4.0.2', held_tag: null }) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Skip this version of sonarr main' }))
  expect(body(f, 'POST /api/updates/sonarr/skip')).toEqual({ tag: '4.0.2' })
  await vi.waitFor(() => expect(f.mock.calls.filter((c) => String(c[0]).endsWith('/api/updates')).length).toBe(2))
})

test('Hold posts the tag; a held row offers Unhold (DELETE) and no Hold', async () => {
  const f = stubFetch(routes([offer()], { 'POST /api/updates/sonarr/hold': res({ app: 'sonarr', skipped_tag: null, held_tag: '4.0.2' }) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Hold sonarr main' }))
  expect(body(f, 'POST /api/updates/sonarr/hold')).toEqual({ tag: '4.0.2' })
})

test('Unhold sends DELETE', async () => {
  const f = stubFetch(routes([offer({ held_tag: '4.0.2' })], { 'DELETE /api/updates/sonarr/hold': res({ app: 'sonarr', skipped_tag: null, held_tag: null }) }))
  open()
  expect(await screen.findByText('Held at 4.0.2.')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Hold sonarr main' })).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Unhold sonarr' }))
  expect(sent(f, 'DELETE /api/updates/sonarr/hold')).toBeDefined()
})

test('applying a major asks first, then sends allow_major; cancel sends nothing', async () => {
  const f = stubFetch(routes([offer({ bump: 'major' })], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  expect(await within(await screen.findByRole('dialog')).findByText('This includes a major update — read the release notes')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Apply sonarr' }))
  await userEvent.click(screen.getByRole('button', { name: 'Apply major update' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true })
})

test('an unidentified running version asks with the downgrade warning, then sends allow_major', async () => {
  const f = stubFetch(routes([offer({ bump: 'track_manual', current_tag: 'latest' })], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  const dialog = await screen.findByRole('dialog', { name: 'Confirm unverified update' })
  expect(dialog).toHaveTextContent('The running version could not be identified; this may be older than what runs now')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Apply sonarr' }))
  await userEvent.click(screen.getByRole('button', { name: 'Apply anyway' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true })
})

test('a major beside an unverified move warns of both, the possible downgrade too', async () => {
  const rows = [offer({ bump: 'major' }), offer({ container: 'sidecar', bump: 'track_manual', current_tag: 'latest' })]
  const f = stubFetch(routes(rows, { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  const dialog = await screen.findByRole('dialog', { name: 'Confirm major and unverified update' })
  expect(dialog).toHaveTextContent('This includes a major update — read the release notes')
  expect(dialog).toHaveTextContent('The running version could not be identified; this may be older than what runs now')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Apply anyway' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true })
})

test('a minor apply needs no dialog and sends no allow_major', async () => {
  const f = stubFetch(routes([offer({ bump: 'minor' })], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr' })
})

test.each([
  ['downgrade_refused', 'refused', 'older version'],
  ['blocked', 'refused', 'is blocked'],
  ['major_requires_allow', 'refused', 'needs an explicit confirmation'],
  ['unidentified', 'refused', 'version of this image could not be identified'],
  ['unverified_version', 'refused', 'running version could not be identified'],
])('a %s notice reads as a mapped message', async (error_class, kind, text) => {
  stubFetch(routes([row({ notice: { kind, at: '2026-11-20T03:00:00Z', error_class, message: 'raw server text' } })]))
  open()
  const note = await screen.findByText(new RegExp(text))
  expect(note).toHaveAttribute('role', 'note')
  expect(screen.queryByText('raw server text')).toBeNull()
})

test('an untested refusal notice reads as a mapped message', async () => {
  stubFetch(routes([row({ notice: { kind: 'refused', at: '2026-12-01T03:00:00Z', error_class: 'untested_requires_allow', message: 'raw server text' } })]))
  open()
  const note = await screen.findByText(/Update refused: this version is newer than Stackhull has tested/)
  expect(note).toHaveAttribute('role', 'note')
  expect(screen.queryByText('raw server text')).toBeNull()
})

// WP-349: the untested offer is its own tier; it applies only after the acknowledgement, never by default.
const untested = (over = {}) => row({
  current_tag: '4.0.1', available_tag: null, available_version: null, available_digest: null, bump: null,
  ceiling: '4.0', untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'minor', ...over,
})

test('the untested-only row reads Update (not validated) and confirms with allow_untested', async () => {
  const f = stubFetch(routes([untested()], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Update (not validated)' }))
  const dialog = await screen.findByRole('dialog', { name: 'Confirm not yet validated update' })
  expect(dialog).toHaveTextContent('This version is newer than Stackhull has tested')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Update (not validated)' }))
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Apply anyway' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_untested: true })
})

test('an untested major move needs both acknowledgements', async () => {
  const f = stubFetch(routes([untested({ untested_bump: 'major' })], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Update (not validated)' }))
  const dialog = await screen.findByRole('dialog', { name: 'Confirm major and not yet validated update' })
  expect(dialog).toHaveTextContent('This includes a major update — read the release notes')
  expect(dialog).toHaveTextContent('This version is newer than Stackhull has tested')
  expect(dialog).toHaveTextContent('This applies to: main.')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Apply anyway' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true, allow_untested: true })
})

test('an untested tag beside a digest-only move still reads Update (not validated)', async () => {
  const f = stubFetch(routes([untested({ available_digest: 'sha256:ccccccccccccffff' })],
    { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Update (not validated)' }))
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Apply anyway' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_untested: true })
})

test('an untested target from an unidentified running tag needs both acknowledgements', async () => {
  const f = stubFetch(routes([untested({ current_tag: 'latest', untested_bump: 'track_manual' })],
    { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Update (not validated)' }))
  const dialog = await screen.findByRole('dialog', { name: 'Confirm unverified and not yet validated update' })
  expect(dialog).toHaveTextContent('The running version could not be identified')
  expect(dialog).toHaveTextContent('This version is newer than Stackhull has tested')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Apply anyway' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true, allow_untested: true })
})

test('a validated offer beside an untested one still applies as today, with no confirm', async () => {
  const f = stubFetch(routes([offer({ untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'minor' })],
    { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr' })
})

test('the untested offer shows its line and badge on the row', async () => {
  stubFetch(routes([untested()]))
  open()
  const li = await screen.findByLabelText('sonarr main')
  expect(within(li).getByText(/Newer version 4\.1\.0/)).toBeInTheDocument()
  expect(within(li).getByText('not yet validated')).toHaveAttribute('data-tone', 'warn')
})

test('a scheduled skip notice shows the recorded message', async () => {
  stubFetch(routes([row({ notice: { kind: 'skipped', at: '2026-11-20T03:00:00Z', error_class: null, message: 'left alone: major update' } })]))
  open()
  expect(await screen.findByText('left alone: major update')).toHaveAttribute('data-kind', 'skipped')
})

test('a track the job refused as a major opens the dialog on the next Apply and sends allow_major', async () => {
  const notice = { kind: 'refused', at: '2026-11-20T03:00:00Z', error_class: 'major_requires_allow', message: 'x' }
  const f = stubFetch(routes([offer({ bump: 'track', current_tag: 'latest', notice })], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply major update' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true })
})

test('apply on a patch row opens the major dialog when a sibling container has a major', async () => {
  const f = stubFetch(routes([offer({ container: 'main' }), offer({ container: 'db', bump: 'major' })], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply major update' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true })
})

test('Unhold shows once per app, however many containers are held', async () => {
  stubFetch(routes([offer({ container: 'main', held_tag: '4.0.2' }), offer({ container: 'db', held_tag: '4.0.2' })]))
  open()
  await screen.findByLabelText('sonarr main')
  expect(screen.getAllByRole('button', { name: 'Unhold sonarr' })).toHaveLength(1)
})

// WP-205 S6: allow_major, skip, hold and unhold need a recent re-auth; the shared client retries once.
const reauthOnce = (ok: unknown, status = 200) => {
  let n = 0
  const fn = () => { n += 1; return n === 1 ? res({ code: 'reauth_required', message: 'confirm your password' }, 403) : res(ok, status) }
  return Object.assign(fn, { count: () => n })
}

test('a major apply is retried after the re-auth dialog', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  const apply = reauthOnce({ job_ids: [9] }, 202)
  const f = stubFetch(routes([offer({ bump: 'major' })], { 'POST /api/updates/apply': apply }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply sonarr' }))
  await userEvent.click(screen.getByRole('button', { name: 'Apply major update' }))
  await vi.waitFor(() => expect(apply.count()).toBe(2))
  expect(requestReauth).toHaveBeenCalledTimes(1)
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'sonarr', allow_major: true })
})

test('a hold is retried after the re-auth dialog', async () => {
  const requestReauth = vi.fn(async () => true)
  configureClient({ onUnauthorized: () => {}, requestReauth })
  const hold = reauthOnce({ app: 'sonarr', skipped_tag: null, held_tag: '4.0.2' })
  const f = stubFetch(routes([offer()], { 'POST /api/updates/sonarr/hold': hold }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Hold sonarr main' }))
  await vi.waitFor(() => expect(hold.count()).toBe(2))
  expect(requestReauth).toHaveBeenCalledTimes(1)
  expect(body(f, 'POST /api/updates/sonarr/hold')).toEqual({ tag: '4.0.2' })
  expect(screen.queryByText('confirm your password')).not.toBeInTheDocument()
})

test('an offer links to its release notes, and the major note shows inline', async () => {
  stubFetch(routes([offer({ bump: 'major', release_notes_url: 'https://example.com/releases/tag/5.0.0' })]))
  open()
  const li = await screen.findByLabelText('sonarr main')
  expect(within(li).getByText('This includes a major update — read the release notes')).toBeInTheDocument()
  const link = within(li).getByRole('link', { name: 'Release notes' })
  expect(link).toHaveAttribute('href', 'https://example.com/releases/tag/5.0.0')
  expect(link).toHaveAttribute('rel', 'noopener noreferrer')
})

test('no release-notes link without a URL', async () => {
  stubFetch(routes([offer({ release_notes_url: null })]))
  open()
  await screen.findByLabelText('sonarr main')
  expect(screen.queryByRole('link', { name: 'Release notes' })).toBeNull()
})

test('Apply all shows the held warning', async () => {
  stubFetch(routes([offer()], { 'POST /api/updates/apply': res({ job_ids: [9], warning: 'a migration is not finalized' }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply all' }))
  expect(await screen.findByText('Warning: a migration is not finalized.')).toBeInTheDocument()
})

test('a version offer shows no "up to date" badge and keeps the v of both tags; a digest state reads as words', async () => {
  stubFetch(routes([
    offer({ current_tag: 'v2.38.3', available_tag: 'v2.38.4', available_version: '2.38.4', available_digest: null, last_result: 'up_to_date' }),
    row({ app: 'radarr', available_digest: null, last_result: 'up_to_date' }),
  ]))
  open()
  const li = await screen.findByLabelText('sonarr main')
  expect(li).toHaveTextContent('v2.38.3 → v2.38.4')
  expect(within(li).queryByText('up to date')).toBeNull()
  expect(within(li).queryByText('up_to_date')).toBeNull()
  const radarr = screen.getByLabelText('radarr main')
  expect(within(radarr).getByText('up to date')).toBeInTheDocument()
  expect(within(radarr).queryByText('up_to_date')).toBeNull()
})

test('supporting containers sit under their app with one Apply for the app and a marker', async () => {
  const f = stubFetch(routes([
    row({ app: 'prowlarr', container: 'exporter', sidecar: true, available_digest: null }),
    row({ app: 'prowlarr', container: 'main', sidecar: false }),
  ], { 'POST /api/updates/apply': res({ job_ids: [9] }, 202) }))
  open()
  await screen.findByLabelText('prowlarr main')
  expect(screen.getAllByRole('button', { name: /^Apply prowlarr/ })).toHaveLength(1)
  expect(screen.getByLabelText('prowlarr exporter')).toHaveTextContent('supporting container')
  expect(screen.getByLabelText('prowlarr main')).not.toHaveTextContent('supporting container')
  await userEvent.click(screen.getByRole('button', { name: 'Apply prowlarr' }))
  expect(body(f, 'POST /api/updates/apply')).toEqual({ app: 'prowlarr' })
})
