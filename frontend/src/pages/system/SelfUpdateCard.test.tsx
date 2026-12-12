import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { SelfUpdate } from './SelfUpdate'

// WP-234b: target and bump, automatic updates, release notes, what's new, rollback.
beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => vi.unstubAllGlobals())

const GET = 'GET /api/system/self-update?refresh=true'
const PREVIEW = 'GET /api/system/self-update?refresh=true&preview=true'
const info = (o: Partial<Schemas['SelfUpdateOut']> = {}): Schemas['SelfUpdateOut'] => ({
  current: '1.0.0', latest: '1.0.0', update_available: false, in_progress: false, last: null, ...o,
})
const rbOut = (o: Partial<Schemas['RollbackOut']> = {}): Schemas['RollbackOut'] => ({
  available: true, to_version: '1.0.0', from_version: '1.1.0', finished: 1, db_restore: false, refused_reason: null,
  changed_since: null, warning: null, segment_revert: false, ...o,
})
const auto = (o: Partial<Schemas['AutoUpdateOut']> = {}): Schemas['AutoUpdateOut'] => ({ enabled: false, blocked: null, reason: null, ...o })
const upd = (o: Partial<Schemas['SelfUpdateOut']> = {}) =>
  info({ latest: '1.1.0', target: '1.1.0', bump: 'minor', update_available: true, auto_update: auto(), ...o })
const body = (f: ReturnType<typeof stubFetch>, key: string) => JSON.parse(sent(f, key)!.body as string)

test('the target and its bump badge are shown; a patch carries no major warning', async () => {
  stubFetch({ [GET]: res(upd({ bump: 'patch', target: '1.0.1', latest: '1.0.1' })) })
  render(<SelfUpdate />)
  expect(await screen.findByText('patch update')).not.toHaveAttribute('data-tone')
  expect(screen.getByText('1.0.1', { selector: '.mono' })).toBeInTheDocument()
  expect(screen.queryByText(/never installed automatically/)).toBeNull()
})

test('a warning in the target notes is red before the update', async () => {
  const preview: Schemas['NotesPreviewOut'] = {
    state: 'ready', reason: null, notes: [], risk: { kind: 'migration', note: 'the state root moves' },
  }
  stubFetch({ [GET]: res(upd({ preview })) })
  render(<SelfUpdate />)
  const alert = await screen.findByRole('alert')
  expect(alert).toHaveAttribute('data-tone', 'fail')
  expect(alert).toHaveTextContent('Migration required: the state root moves. Back up before you update.')
})

test('a major shows the badge and the manual-update warning', async () => {
  stubFetch({ [GET]: res(upd({ bump: 'major', target: '2.0.0', latest: '2.0.0' })) })
  render(<SelfUpdate />)
  expect(await screen.findByText('major update')).toBeInTheDocument()
  expect(screen.getByRole('alert')).toHaveTextContent('never installed automatically')
  expect(screen.getByRole('button', { name: 'Update to 2.0.0' })).toBeInTheDocument()
})

test('auto off explains the Update button; turning it on PUTs self_update_auto', async () => {
  let on = false
  const f = stubFetch({
    [GET]: () => res(upd({ auto_update: auto({ enabled: on }) })),
    'GET /api/system/self-update': () => res(upd({ auto_update: auto({ enabled: on }) })),
    'PUT /api/settings/updates': () => { on = true; return res({}) },
  })
  render(<SelfUpdate />)
  const sw = await screen.findByRole('checkbox', { name: /Automatic updates \(patch and minor, after 24 h, in the update window\)/ })
  expect(sw).not.toBeChecked()
  expect(screen.getByText(/installs exactly the shown target version \(1\.1\.0\)/)).toBeInTheDocument()
  await userEvent.click(sw)
  expect(body(f, 'PUT /api/settings/updates')).toEqual({ self_update_auto: true })
  await waitFor(() => expect(screen.getByRole('checkbox', { name: /Automatic updates/ })).toBeChecked())
})

test('auto on and held shows the gate reason; turning it off PUTs false', async () => {
  const f = stubFetch({
    [GET]: res(upd({ auto_update: auto({ enabled: true, blocked: 'too_new', reason: 'the release is less than 24 h old' }) })),
    'GET /api/system/self-update': res(upd({ auto_update: auto() })),
    'PUT /api/settings/updates': res({}),
  })
  render(<SelfUpdate />)
  const sw = await screen.findByRole('checkbox', { name: /Automatic updates/ })
  expect(sw).toBeChecked()
  expect(screen.getByRole('status')).toHaveTextContent('Held: the release is less than 24 h old')
  await userEvent.click(sw)
  expect(body(f, 'PUT /api/settings/updates')).toEqual({ self_update_auto: false })
})

test('a failed toggle shows the error inline', async () => {
  stubFetch({
    [GET]: res(upd()),
    'PUT /api/settings/updates': res({ code: 'validation_error', message: 'the update window is not set' }, 422),
  })
  render(<SelfUpdate />)
  await userEvent.click(await screen.findByRole('checkbox', { name: /Automatic updates/ }))
  expect(await screen.findByRole('alert')).toHaveTextContent('the update window is not set')
})

test('release notes are text-only: HTML and ESC are inert, a tiny markdown subset renders, only https URLs link', async () => {
  const text = '<img src=x onerror=alert(1)> **bold** \u001b[31mred\nWarning: back up first\nsee https://example.com/notes and http://example.com/no'
  stubFetch({ [GET]: res(upd({ preview: { state: 'ready', reason: null, notes: [{ version: '1.1.0', text }] } })) })
  const { container } = render(<SelfUpdate />)
  const notes = await screen.findByRole('region', { name: 'Release notes' })
  expect(notes.querySelector('img')).toBeNull()
  expect(container.innerHTML).not.toContain('\u001b')
  expect(notes.textContent).toContain('<img src=x onerror=alert(1)> bold [31mred')
  expect(within(notes).getByText('bold').tagName).toBe('STRONG')
  expect(notes.textContent).not.toContain('**bold**')
  const links = within(notes).getAllByRole('link')
  expect(links).toHaveLength(1)
  expect(links[0]).toHaveAttribute('href', 'https://example.com/notes')
  expect(within(notes).getByText('Warning: back up first').closest('[role="note"]')).toHaveClass('su-note-warn')
})

test('notes unavailable is explained', async () => {
  stubFetch({ [GET]: res(upd({ preview: { state: 'unavailable', reason: 'the wheel is too large; the release notes appear after the update', notes: [] } })) })
  render(<SelfUpdate />)
  expect(await screen.findByRole('alert')).toHaveTextContent('The release notes are unavailable: the wheel is too large')
})

test('Check for updates asks for the refresh and the preview, then shows the notes', async () => {
  const f = stubFetch({
    [GET]: res(upd({ preview: { state: 'not_checked', reason: 'check for updates first', notes: [] } })),
    [PREVIEW]: res(upd({ preview: { state: 'ready', reason: null, notes: [{ version: '1.1.0', text: 'Faster startup' }] } })),
  })
  render(<SelfUpdate />)
  expect(await screen.findByText('check for updates first')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Check for updates' }))
  expect(await screen.findByText('Faster startup')).toBeInTheDocument()
  expect(sent(f, PREVIEW)).toBeDefined()
})

test('the confirm dialog is modal and carries the restart note', async () => {
  stubFetch({ [GET]: res(upd()) })
  render(<SelfUpdate />)
  await userEvent.click(await screen.findByRole('button', { name: 'Update to 1.1.0' }))
  const d = screen.getByRole('dialog')
  expect(d).toHaveAttribute('aria-modal', 'true')
  expect(within(d).getByText(/restarts and reconnects/)).toBeInTheDocument()
})

test('a 409 refusal on update shows its refusals inline', async () => {
  stubFetch({
    [GET]: res(upd()),
    'POST /api/system/self-update': res({ code: 'conflict', message: 'refused', detail: { refusals: [{ message: 'a migration is running' }] } }, 409),
  })
  render(<SelfUpdate />)
  await userEvent.click(await screen.findByRole('button', { name: 'Update to 1.1.0' }))
  await userEvent.click(screen.getByRole('button', { name: 'Update' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('a migration is running')
})

test("what's new shows the installed version's notes and Dismiss posts seen", async () => {
  const f = stubFetch({
    [GET]: res(info({ current: '1.1.0', whats_new: { from_version: '1.0.0', to_version: '1.1.0', seen: false, notes: [{ version: '1.1.0', text: 'Rollback button' }] } })),
    'POST /api/system/self-update/whats-new/seen': res({ version: '1.1.0', seen: true }),
  })
  render(<SelfUpdate />)
  expect(await screen.findByText('Rollback button')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
  expect(sent(f, 'POST /api/system/self-update/whats-new/seen')).toBeDefined()
  await waitFor(() => expect(screen.queryByText('Rollback button')).toBeNull())
})

test("seen what's new is not shown", async () => {
  stubFetch({ [GET]: res(info({ whats_new: { from_version: '0.9.0', to_version: '1.0.0', seen: true, notes: [{ version: '1.0.0', text: 'Old news' }] } })) })
  render(<SelfUpdate />)
  await screen.findByText('Running 1.0.0')
  expect(screen.queryByText('Old news')).toBeNull()
})

test('no rollback button when none is available', async () => {
  stubFetch({ [GET]: res(info({ rollback: rbOut({ available: false, to_version: null, refused_reason: 'no update to roll back' }) })) })
  render(<SelfUpdate />)
  await screen.findByText('Running 1.0.0')
  expect(screen.queryByRole('button', { name: /Roll back/ })).toBeNull()
})

test('a refused rollback shows the reason and disables the button', async () => {
  stubFetch({ [GET]: res(info({ rollback: rbOut({ available: false, refused_reason: 'an app was installed since the update' }) })) })
  render(<SelfUpdate />)
  expect(await screen.findByRole('alert')).toHaveTextContent('an app was installed since the update')
  expect(screen.getByRole('button', { name: 'Roll back to 1.0.0' })).toBeDisabled()
})

test('a rollback without a database restore confirms with the versions and posts confirm', async () => {
  const f = stubFetch({
    [GET]: res(info({ rollback: rbOut({ warning: 'Settings stay.' }) })),
    'POST /api/system/self-update/rollback': res({ job_id: 8, ts: 't2', to_version: '1.0.0', from_version: '1.1.0', warning: null }, 202),
  })
  render(<SelfUpdate />)
  await userEvent.click(await screen.findByRole('button', { name: 'Roll back to 1.0.0' }))
  const d = screen.getByRole('dialog')
  expect(d).toHaveTextContent('Roll back from 1.1.0 to 1.0.0')
  expect(d).toHaveTextContent('The database will not be restored')
  expect(d).toHaveTextContent('Settings stay.')
  await userEvent.click(within(d).getByRole('button', { name: 'Roll back' }))
  expect(body(f, 'POST /api/system/self-update/rollback')).toEqual({ confirm: true })
  expect(await screen.findByRole('region', { name: 'Job 8' })).toBeInTheDocument()
  expect(screen.getByText(/restarts and reconnects/)).toBeInTheDocument()
})

test('a rollback that restores the database shows what is lost and needs the exact phrase', async () => {
  const f = stubFetch({
    [GET]: res(info({ rollback: rbOut({ db_restore: true, changed_since: { jobs: 3, activity: 12 }, warning: 'Settings revert.' }) })),
    'POST /api/system/self-update/rollback': res({ job_id: 9, ts: 't3', to_version: '1.0.0', from_version: '1.1.0', warning: null }, 202),
  })
  render(<SelfUpdate />)
  await userEvent.click(await screen.findByRole('button', { name: 'Roll back to 1.0.0' }))
  const d = screen.getByRole('dialog')
  expect(d).toHaveTextContent('The database will be restored')
  expect(d).toHaveTextContent('loses 3 jobs and 12 activity rows')
  expect(d).toHaveTextContent('Settings revert.')
  const go = within(d).getByRole('button', { name: 'Roll back' })
  expect(go).toBeDisabled()
  await userEvent.type(within(d).getByRole('textbox'), 'roll back')
  expect(go).toBeEnabled()
  await userEvent.click(go)
  expect(sent(f, 'POST /api/system/self-update/rollback')).toBeDefined()
  expect(await screen.findByRole('region', { name: 'Job 9' })).toBeInTheDocument()
})

test('a 409 on the rollback shows inline and the dialog stays open', async () => {
  stubFetch({
    [GET]: res(info({ rollback: rbOut() })),
    'POST /api/system/self-update/rollback': res({ code: 'conflict', message: 'the rollback is refused: a job ran' }, 409),
  })
  render(<SelfUpdate />)
  await userEvent.click(await screen.findByRole('button', { name: 'Roll back to 1.0.0' }))
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Roll back' }))
  expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent('the rollback is refused: a job ran')
})
