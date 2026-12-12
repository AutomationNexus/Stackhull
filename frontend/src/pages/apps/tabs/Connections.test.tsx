import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { res, sent, stubFetch } from '../../../test/helpers'
import { Connections } from './Connections'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => vi.unstubAllGlobals())

const app = { id: 'sonarr', name: 'Sonarr', installed: true } as Schemas['AppDetail']
const link = (id: number, status: string, over: Partial<Schemas['LinkOut']> = {}): Schemas['LinkOut'] => ({
  id, consumer: 'sonarr', provider: `prov${id}`, capability: 'indexer', mode: 'auto', status,
  last_sync: '2026-10-18T10:00:00Z', last_error: null, last_writes: 2, hint: null, managed: [], ...over,
})

test('each status renders, and Take over only for exists-unmanaged and conflict', async () => {
  const statuses = ['ok', 'pending', 'error', 'inactive', 'checklist', 'exists-unmanaged', 'conflict']
  stubFetch({ 'GET /api/apps/sonarr/links': res(statuses.map((s, i) => link(i + 1, s, s === 'conflict' ? { hint: 'Take over to adopt it', last_error: 'slot taken' } : {}))) })
  render(<Connections app={app} busy={false} onJob={vi.fn()} />)
  expect(await screen.findAllByRole('listitem')).toHaveLength(statuses.length)
  for (const [i, s] of statuses.entries()) {
    const row = within(screen.getByRole('listitem', { name: `sonarr to prov${i + 1}` }))
    expect(row.getByText(s)).toBeInTheDocument()
    expect(row.getByRole('button', { name: 'Test' })).toBeInTheDocument()
    expect(row.getByRole('button', { name: 'Sync' })).toBeInTheDocument()
    expect(!!row.queryByRole('button', { name: 'Take over' })).toBe(s === 'exists-unmanaged' || s === 'conflict')
  }
  expect(screen.getByText(/Not managed by Stackhull/)).toBeInTheDocument()
  expect(screen.getByText('slot taken')).toBeInTheDocument()
  expect(screen.getByText('Take over to adopt it')).toBeInTheDocument()
})

test('mode off lists the entries that will be deleted and only then puts', async () => {
  const f = stubFetch({
    'GET /api/apps/sonarr/links': res([link(4, 'ok', { managed: [{ kind: 'indexer', id: '1', name: 'Sonarr (CS)' }, { kind: 'tag', id: '2', name: 'cs' }] })]),
    'PUT /api/links/4/mode': res({ job_id: 9 }, 202),
  })
  const onJob = vi.fn()
  render(<Connections app={app} busy={false} onJob={onJob} />)
  await userEvent.selectOptions(await screen.findByLabelText('Mode of sonarr to prov4'), 'off')
  expect(screen.getByRole('alertdialog')).toHaveTextContent('Will be deleted from sonarr: Sonarr (CS), cs.')
  expect(sent(f, 'PUT /api/links/4/mode')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Turn off' }))
  expect(JSON.parse(sent(f, 'PUT /api/links/4/mode')?.body as string)).toEqual({ mode: 'off' })
  expect(onJob).toHaveBeenCalledWith(9)
})

test('mode off with nothing recorded says so, and a null job shows no job view', async () => {
  const f = stubFetch({
    'GET /api/apps/sonarr/links': res([link(4, 'ok')]),
    'PUT /api/links/4/mode': res({ job_id: null }),
  })
  const onJob = vi.fn()
  render(<Connections app={app} busy={false} onJob={onJob} />)
  await userEvent.selectOptions(await screen.findByLabelText('Mode of sonarr to prov4'), 'off')
  expect(screen.getByRole('alertdialog')).toHaveTextContent('Nothing to delete from sonarr.')
  await userEvent.click(screen.getByRole('button', { name: 'Turn off' }))
  expect(onJob).not.toHaveBeenCalled()
  expect(f.mock.calls.filter((c) => c[0] === '/api/apps/sonarr/links')).toHaveLength(2) // reloaded
})

test('Keep the link cancels without a request', async () => {
  const f = stubFetch({ 'GET /api/apps/sonarr/links': res([link(4, 'ok')]) })
  render(<Connections app={app} busy={false} onJob={vi.fn()} />)
  await userEvent.selectOptions(await screen.findByLabelText('Mode of sonarr to prov4'), 'off')
  await userEvent.click(screen.getByRole('button', { name: 'Keep the link' }))
  expect(screen.queryByRole('alertdialog')).toBeNull()
  expect(sent(f, 'PUT /api/links/4/mode')).toBeUndefined()
})

test('Test shows ok or the message, Sync and Re-sync hand the job over', async () => {
  const f = stubFetch({
    'GET /api/apps/sonarr/links': res([link(4, 'ok')]),
    'POST /api/links/4/test': res({ ok: false, message: 'prov4 returned 401', writes: 0 }),
    'POST /api/links/4/sync': res({ job_id: 11 }, 202),
    'POST /api/links/sync-all': res({ job_id: 12 }, 202),
  })
  const onJob = vi.fn()
  render(<Connections app={app} busy={false} onJob={onJob} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Test' }))
  expect(await screen.findByRole('status')).toHaveTextContent('prov4 returned 401')
  await userEvent.click(screen.getByRole('button', { name: 'Sync' }))
  await userEvent.click(screen.getByRole('button', { name: 'Re-sync' }))
  expect(onJob.mock.calls).toEqual([[11], [12]])
  expect(JSON.parse(sent(f, 'POST /api/links/sync-all')?.body as string)).toEqual({ app: 'sonarr' })
})

test('Test says "not checked" apart from "ok" when the provider has no probe', async () => {
  stubFetch({
    'GET /api/apps/sonarr/links': res([link(4, 'ok')]),
    'POST /api/links/4/test': res({ ok: true, checked: false, message: 'auth not checkable for this provider', writes: 0 }),
  })
  render(<Connections app={app} busy={false} onJob={vi.fn()} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Test' }))
  expect(await screen.findByRole('status')).toHaveTextContent('not checked: auth not checkable for this provider')
  expect(screen.getByRole('status')).not.toHaveTextContent(/: ok$/)
})

test('job buttons are disabled while a job runs and an API refusal is shown', async () => {
  stubFetch({
    'GET /api/apps/sonarr/links': res([link(4, 'conflict')]),
    'POST /api/links/4/take-over': res({ code: 'conflict', message: 'a job is running' }, 409),
  })
  const { rerender } = render(<Connections app={app} busy={false} onJob={vi.fn()} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Take over' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('a job is running')
  rerender(<Connections app={app} busy onJob={vi.fn()} />)
  for (const n of ['Sync', 'Take over', 'Re-sync']) expect(screen.getByRole('button', { name: n })).toBeDisabled()
  expect(screen.getByLabelText('Mode of sonarr to prov4')).toBeDisabled()
})

test('a link deferred until the consumer joins the shared VPN keeps its error text and its redeploy hint', async () => {
  const join = 'deferred: the consumer has not joined the shared VPN yet; its redeploy joins it and loads the new config'
  stubFetch({ 'GET /api/apps/sonarr/links': res([link(1, 'pending', { last_error: join, hint: 'Redeploy the consumer: its redeploy joins the shared VPN and loads the new config' })]) })
  render(<Connections app={app} busy={false} onJob={vi.fn()} />)
  const r = within(await screen.findByRole('listitem', { name: 'sonarr to prov1' }))
  expect(r.queryByText("until the app's first update")).toBeNull()
  expect(r.getByRole('alert')).toHaveTextContent(join)
  expect(r.getByText(/Redeploy the consumer/)).toBeInTheDocument()
  expect(r.getByText('pending')).toBeInTheDocument()
})

test("a link deferred to the first update shows \"deferred\" until then, not pending or an alert", async () => {
  const deferred = 'deferred: the consumer runs its v1 image until its upgrade (MIGRATION section 9)'
  stubFetch({ 'GET /api/apps/sonarr/links': res([link(1, 'pending', { last_error: deferred }), link(2, 'pending', { last_error: 'prov2 timed out' })]) })
  render(<Connections app={app} busy={false} onJob={vi.fn()} />)
  const d = within(await screen.findByRole('listitem', { name: 'sonarr to prov1' }))
  expect(d.getByText('deferred')).toBeInTheDocument()
  expect(d.getByText("until the app's first update")).toBeInTheDocument()
  expect(d.queryByText('pending')).toBeNull()
  expect(d.queryByRole('alert')).toBeNull()
  const p = within(screen.getByRole('listitem', { name: 'sonarr to prov2' }))
  expect(p.getByText('pending')).toBeInTheDocument()
  expect(p.getByRole('alert')).toHaveTextContent('prov2 timed out')
})
