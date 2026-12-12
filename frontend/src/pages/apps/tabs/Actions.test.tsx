import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { AuthProvider } from '../../../auth/AuthContext'
import { res, sent, stubFetch } from '../../../test/helpers'
import { Actions } from './Actions'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => vi.unstubAllGlobals())

const app = {
  id: 'plex', name: 'Plex', group: 'media', requires: [], installed: true, has_icon: false, capabilities: [], manifest_version: 1, last_job: null,
  deployment: null, containers: [], binds: [], addresses: [], vpn_namespace_stale: false, vpn_applied: true,
} as Schemas['AppDetail']

test('Stop asks first and queues with ?confirm=true only after Confirm', async () => {
  const onJob = vi.fn()
  const f = stubFetch({
    'GET /api/apps/plex/dependents': res({ app: 'plex', required_by: ['overseerr'], linked_by: [], confirm_required: true }),
    'POST /api/apps/plex/stop?confirm=true': res({ job_id: 8 }, 202),
  })
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await userEvent.click(screen.getByRole('button', { name: 'Stop' }))
  const dialog = await screen.findByRole('dialog', { name: 'Stop Plex' })
  expect(sent(f, 'POST /api/apps/plex/stop?confirm=true')).toBeUndefined()
  await userEvent.click(within(dialog).getByRole('button', { name: 'Stop Plex' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(8))
  expect(sent(f, 'POST /api/apps/plex/stop?confirm=true')).toBeTruthy()
})

test('Restart posts directly without dependents and asks first with them', async () => {
  const onJob = vi.fn()
  const f = stubFetch({
    'GET /api/apps/plex/dependents': res({ app: 'plex', required_by: [], linked_by: [], confirm_required: false }),
    'POST /api/apps/plex/restart': res({ job_id: 9 }, 202),
  })
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await userEvent.click(screen.getByRole('button', { name: 'Restart' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(9))
  expect(sent(f, 'POST /api/apps/plex/restart')).toBeTruthy()
  expect(screen.queryByRole('dialog')).toBeNull()
})

test('Restart with dependents opens the dialog and confirms with ?confirm=true', async () => {
  const onJob = vi.fn()
  const f = stubFetch({
    'GET /api/apps/plex/dependents': res({ app: 'plex', required_by: ['overseerr'], linked_by: ['sonarr'], confirm_required: true }),
    'POST /api/apps/plex/restart?confirm=true': res({ job_id: 10 }, 202),
  })
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await userEvent.click(screen.getByRole('button', { name: 'Restart' }))
  const dialog = await screen.findByRole('dialog', { name: 'Restart Plex' })
  expect(screen.getByText('Linked apps that lose it: sonarr')).toBeInTheDocument()
  await userEvent.click(within(dialog).getByRole('button', { name: 'Restart Plex' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(10))
  expect(sent(f, 'POST /api/apps/plex/restart?confirm=true')).toBeTruthy()
})

test('Start still posts directly', async () => {
  const onJob = vi.fn()
  const f = stubFetch({ 'POST /api/apps/plex/start': res({ job_id: 11 }, 202) })
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await userEvent.click(screen.getByRole('button', { name: 'Start' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(11))
  expect(sent(f, 'POST /api/apps/plex/start')).toBeTruthy()
})

test('every button is disabled while a job runs', () => {
  render(<Actions app={app} busy onJob={vi.fn()} />)
  for (const b of screen.getAllByRole('button')) expect(b).toBeDisabled()
})

test('a refused verb shows the server message', async () => {
  stubFetch({ 'POST /api/apps/plex/start': res({ code: 'conflict', message: 'a job is running' }, 409) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await userEvent.click(screen.getByRole('button', { name: 'Start' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('a job is running')
})

const row = (over = {}) => ({ app: 'plex', container: 'main', available_digest: 'sha256:bbbbbbbbbbbbffff', held_digest: null, ...over })
const preview = {
  app: 'plex', snapshot_job: 5, source_rev: 2, created_at: '2026-10-17T03:00:00Z', age_seconds: 7200,
  current: { main: 'sha256:bbbbbbbbbbbbffff' }, restored: { main: 'sha256:aaaaaaaaaaaaffff' }, warnings: ['data is not rolled back'],
}

test('Update is enabled only with an available digest and posts the app', async () => {
  const onJob = vi.fn()
  const f = stubFetch({ 'GET /api/updates': res([row()]), 'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(JSON.parse(sent(f, 'POST /api/updates/apply')!.body as string)).toEqual({ app: 'plex' })
  expect(onJob).toHaveBeenCalledWith(9)
})

test('Update stays disabled when nothing is available', async () => {
  stubFetch({ 'GET /api/updates': res([row({ available_digest: null })]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText('No update is available.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Update' })).toBeDisabled()
})

test('a held app shows the hold note', async () => {
  stubFetch({ 'GET /api/updates': res([row({ held_digest: 'sha256:cccc' })]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText(/rolled back by hand; only a manual update applies it/)).toBeInTheDocument()
})

test('Roll back shows the preview first; only Confirm queues the job, through re-auth', async () => {
  let calls = 0
  const onJob = vi.fn()
  const f = stubFetch({
    'GET /api/auth/setup': res({ setup_required: false }),
    'GET /api/auth/session': res({ username: 'admin' }),
    'GET /api/updates': res([row()]),
    'POST /api/updates/rollback/plex/preview': res(preview),
    'POST /api/auth/reauth': res({}),
    'POST /api/updates/rollback/plex': () => (++calls === 1 ? res({ code: 'reauth_required', message: 'confirm' }, 403) : res({ job_id: 12 }, 202)),
  })
  render(<MemoryRouter><AuthProvider><Actions app={app} busy={false} onJob={onJob} /></AuthProvider></MemoryRouter>)
  await userEvent.click(await screen.findByRole('button', { name: 'Roll back' }))
  expect(await screen.findByText('main: bbbbbbbbbbbb -> aaaaaaaaaaaa')).toBeInTheDocument()
  expect(screen.getByText('data is not rolled back')).toBeInTheDocument()
  expect(sent(f, 'POST /api/updates/rollback/plex')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm roll back' }))
  await userEvent.type(await screen.findByLabelText('Password'), 'TEST-pw')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(12))
  expect(calls).toBe(2)
})

test('Update and Roll back are disabled while a job runs', async () => {
  stubFetch({ 'GET /api/updates': res([row()]) })
  render(<Actions app={app} busy onJob={vi.fn()} />)
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeDisabled()
})

const apply = (f: ReturnType<typeof stubFetch>) => JSON.parse(sent(f, 'POST /api/updates/apply')!.body as string)
const refused = { kind: 'refused', at: '2026-11-20T03:00:00Z', error_class: 'major_requires_allow', message: 'x' }

test('Update is enabled by a version offer alone and sends no allow_major', async () => {
  const f = stubFetch({ 'GET /api/updates': res([row({ available_digest: null, available_tag: '4.0.2', bump: 'minor' })]), 'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(apply(f)).toEqual({ app: 'plex' })
})

test.each([
  ['a major', { bump: 'major' }],
  ['a refused track', { bump: 'track', notice: refused }],
])('Update for %s goes through the major dialog and sends allow_major', async (_n, over) => {
  const f = stubFetch({ 'GET /api/updates': res([row({ available_tag: '5.0.0', ...over })]), 'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  const onJob = vi.fn()
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  expect(await within(await screen.findByRole('dialog')).findByText('This includes a major update — read the release notes')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Apply major update' }))
  await waitFor(() => expect(apply(f)).toEqual({ app: 'plex', allow_major: true }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(9))
})

test.each([
  ['an unidentified running version', { bump: 'track_manual' }],
  ['a refused unverified move', { bump: 'track', notice: { ...refused, error_class: 'unverified_version' } }],
])('Update for %s warns it may be older and sends allow_major', async (_n, over) => {
  const f = stubFetch({ 'GET /api/updates': res([row({ available_tag: '4.0.2', ...over })]), 'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  expect(await screen.findByText('The running version could not be identified; this may be older than what runs now')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Apply anyway' }))
  await waitFor(() => expect(apply(f)).toEqual({ app: 'plex', allow_major: true }))
})

test('without an offer the tab says so; a blocked-only state names the reason', async () => {
  stubFetch({ 'GET /api/updates': res([row({ available_digest: null, available_tag: null })]) })
  const { unmount } = render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText('No update is available.')).toBeInTheDocument()
  unmount()
  stubFetch({ 'GET /api/updates': res([row({ available_digest: null, available_tag: null, blocked_reason: 'needs a reviewed migration' })]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText('A newer version exists but is blocked: needs a reviewed migration Update StackHull; a release that handles this raises the tested version.')).toBeInTheDocument()
  expect(screen.queryByText('No update is available.')).toBeNull()
})

test('a skipped tag without an offer still says no update is available', async () => {
  stubFetch({ 'GET /api/updates': res([row({ available_digest: null, available_tag: null, skipped_tag: '4.0.2' })]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText('No update is available.')).toBeInTheDocument()
})

test('an offer shows the version move, the block, and a release-notes link that opens safely', async () => {
  stubFetch({ 'GET /api/updates': res([row({ available_tag: '4.0.2', available_version: '4.0.2', current_tag: '4.0.1', bump: 'patch',
    blocked_reason: 'on the block list', release_notes_url: 'https://example.com/releases/tag/4.0.2' })]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText(/4\.0\.1 → 4\.0\.2/)).toBeInTheDocument()
  expect(await screen.findByText('Blocked: on the block list Update StackHull; a release that handles this raises the tested version.')).toBeInTheDocument()
  const link = screen.getByRole('link', { name: 'Release notes' })
  expect(link).toHaveAttribute('href', 'https://example.com/releases/tag/4.0.2')
  expect(link).toHaveAttribute('target', '_blank')
  expect(link).toHaveAttribute('rel', 'noopener noreferrer')
})

test('the apply warning shows after Update', async () => {
  stubFetch({ 'GET /api/updates': res([row({ available_tag: '4.0.2', bump: 'minor' })]),
    'POST /api/updates/apply': res({ job_ids: [9], warning: 'a migration is not finalized' }, 202) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(await screen.findByText('Warning: a migration is not finalized.')).toBeInTheDocument()
})

test('the major dialog carries the release-notes link', async () => {
  stubFetch({ 'GET /api/updates': res([row({ available_tag: '5.0.0', bump: 'major', release_notes_url: 'https://example.com/r/5.0.0' })]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  const dialog = await screen.findByRole('dialog')
  expect(within(dialog).getByRole('link', { name: 'Release notes' })).toHaveAttribute('href', 'https://example.com/r/5.0.0')
})

// the untested tier. An app whose only offer is untested labels Update "Update (not validated)" and
// confirms before sending allow_untested; a validated offer still applies as today.
const untested = (over = {}) => row({
  available_digest: null, available_tag: null, available_version: null, bump: null, current_tag: '4.0.1',
  ceiling: '4.0', untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'minor', ...over,
})

test('an untested-only offer labels Update (not validated) and confirms with allow_untested', async () => {
  const f = stubFetch({ 'GET /api/updates': res([untested()]), 'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  const onJob = vi.fn()
  render(<Actions app={app} busy={false} onJob={onJob} />)
  const button = await screen.findByRole('button', { name: 'Update (not validated)' })
  expect(button).toBeEnabled()
  await userEvent.click(button)
  const dialog = await screen.findByRole('dialog', { name: 'Confirm not yet validated update' })
  expect(dialog).toHaveTextContent('This version is newer than StackHull has tested')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
  expect(sent(f, 'POST /api/updates/apply')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Update (not validated)' }))
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Apply anyway' }))
  await waitFor(() => expect(apply(f)).toEqual({ app: 'plex', allow_untested: true }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(9))
})

test('an untested major move on the Actions tab needs both acknowledgements', async () => {
  const f = stubFetch({ 'GET /api/updates': res([untested({ untested_bump: 'major' })]), 'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Update (not validated)' }))
  const dialog = await screen.findByRole('dialog', { name: 'Confirm major and not yet validated update' })
  await userEvent.click(within(dialog).getByRole('button', { name: 'Apply anyway' }))
  await waitFor(() => expect(apply(f)).toEqual({ app: 'plex', allow_major: true, allow_untested: true }))
})

test('a validated offer beside an untested one keeps Update and sends no acknowledgement', async () => {
  const f = stubFetch({ 'GET /api/updates': res([row({ available_tag: '4.0.2', bump: 'minor', untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'minor' })]),
    'POST /api/updates/apply': res({ job_ids: [9] }, 202) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  await waitFor(() => expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(apply(f)).toEqual({ app: 'plex' })
})

test('the Actions tab shows the untested line and badge', async () => {
  stubFetch({ 'GET /api/updates': res([untested()]) })
  render(<Actions app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findByText(/Newer version 4\.1\.0/)).toBeInTheDocument()
  expect(screen.getByText('not yet validated')).toHaveAttribute('data-tone', 'warn')
})

test('a later Start clears the previous verb failure', async () => {
  const onJob = vi.fn()
  stubFetch({
    'GET /api/apps/plex/dependents': res({ code: 'internal', message: 'registry unreachable' }, 503),
    'POST /api/apps/plex/start': res({ job_id: 12 }, 202),
  })
  render(<Actions app={app} busy={false} onJob={onJob} />)
  await userEvent.click(screen.getByRole('button', { name: 'Restart' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('registry unreachable')
  await userEvent.click(screen.getByRole('button', { name: 'Start' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(12))
  expect(screen.queryByRole('alert')).toBeNull()
})
