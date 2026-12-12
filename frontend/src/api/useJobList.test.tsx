/* `api/useJobList` co-located. The list answers its own filter, pages backwards from its oldest row
   without ever showing a duplicate, refreshes the head only while a held row is queued or running (and never in
   a hidden tab), keeps held rows when a request fails, and `useJob` keeps a job on screen when a reload fails. */
import { act, render, screen } from '@testing-library/react'
import { useEffect } from 'react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from './client'
import { PAGE, REFRESH_MS, useJob, useJobList } from './useJobList'
import { res, stubFetch } from '../test/helpers'

const job = (id: number, status = 'succeeded'): Schemas['JobOut'] => ({
  id, kind: 'app.install', status, progress: null, error: null, actor: 'operator', app_id: null,
  created_at: '2026-12-04T10:00:00Z', started_at: null, finished_at: null,
} as unknown as Schemas['JobOut'])

const page = (ids: number[], status = 'succeeded') => ({ jobs: ids.map((id) => job(id, status)) })

const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')
let list: ReturnType<typeof useJobList>
let one: ReturnType<typeof useJob>

function ListProbe({ filter }: { filter: string }) {
  const l = useJobList(filter)
  useEffect(() => { list = l })
  return (
    <p data-testid="list">{`${l.loaded ? 'loaded' : 'loading'}|`
      + `${l.rows.map((j) => `${j.id}:${j.status}`).join(',')}|more=${String(l.more)}|`
      + `paging=${String(l.paging)}|err=${l.error ?? ''}`}</p>
  )
}

function JobProbe({ id }: { id: number }) {
  const j = useJob(id)
  useEffect(() => { one = j })
  return (
    <p data-testid="job">{`${j.loading ? 'loading' : 'loaded'}|`
      + `${j.job ? `${j.job.id}:${j.job.status}` : 'none'}|nf=${String(j.notFound)}|err=${j.error ?? ''}`}</p>
  )
}

const flush = () => act(async () => { for (let i = 0; i < 12; i++) await Promise.resolve() })
const tick = async (ms = REFRESH_MS) => {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
  await flush()
}
const visibility = (state: 'visible' | 'hidden') =>
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })

beforeEach(() => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] }))
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
  else Reflect.deleteProperty(document, 'visibilityState')
})

test('the first page loads, and a short answer means there is no older one', async () => {
  const f = stubFetch({ 'GET /api/jobs?limit=50': res(page([3, 2, 1])) })
  render(<ListProbe filter="" />)
  expect(screen.getByTestId('list')).toHaveTextContent('loading|')
  await flush()
  expect(screen.getByTestId('list')).toHaveTextContent('loaded|3:succeeded,2:succeeded,1:succeeded|more=false|paging=false|err=')
  expect(f.mock.calls[0][0]).toBe('/api/jobs?limit=50')
})

test('a full page offers more, and loadMore asks before the oldest held id without duplicating a row', async () => {
  const first = Array.from({ length: PAGE }, (_, i) => PAGE - i) // 50..1, newest first
  const f = stubFetch({
    'GET /api/jobs?limit=50': res(page(first)),
    'GET /api/jobs?limit=50&before=1': res(page([1, 0])), // a row already held is not added twice
  })
  render(<ListProbe filter="" />)
  await flush()
  expect(screen.getByTestId('list')).toHaveTextContent('more=true|')

  await act(async () => { list.loadMore() })
  await flush()
  const shown = (screen.getByTestId('list').textContent ?? '').split('|')
  const rows = shown[1].split(',')
  expect(shown).toContain('more=false')
  expect(shown).toContain('paging=false')
  expect(rows).toHaveLength(PAGE + 1)
  expect(rows.filter((r) => r === '1:succeeded')).toHaveLength(1)
  expect(rows).toContain('0:succeeded')
  expect(f.mock.calls.map((c) => c[0])).toContain('/api/jobs?limit=50&before=1')
})

test('changing the filter never shows the previous filter\'s rows', async () => {
  stubFetch({
    'GET /api/jobs?limit=50': res(page([1])),
    'GET /api/jobs?status=failed&limit=50': res(page([9], 'failed')),
  })
  const view = render(<ListProbe filter="" />)
  await flush()
  expect(screen.getByTestId('list')).toHaveTextContent('1:succeeded')

  view.rerender(<ListProbe filter="status=failed" />)
  expect(screen.getByTestId('list')).toHaveTextContent('loading|')
  expect(screen.getByTestId('list')).not.toHaveTextContent('1:succeeded')
  await flush()
  expect(screen.getByTestId('list')).toHaveTextContent('9:failed|')
})

test('a held queued or running row refreshes the head every ten seconds', async () => {
  let n = 0
  const f = stubFetch({
    'GET /api/jobs?limit=50': () => {
      n += 1
      return n === 1 ? res(page([5], 'running')) : res(page([5], 'succeeded'))
    },
  })
  render(<ListProbe filter="" />)
  await flush()
  expect(screen.getByTestId('list')).toHaveTextContent('5:running')
  await tick()
  expect(screen.getByTestId('list')).toHaveTextContent('5:succeeded')
  expect(f.mock.calls.filter((c) => c[0] === '/api/jobs?limit=50')).toHaveLength(2)
})

test('a finished list is not refreshed', async () => {
  const f = stubFetch({ 'GET /api/jobs?limit=50': res(page([5])) })
  render(<ListProbe filter="" />)
  await flush()
  await tick(REFRESH_MS * 3)
  expect(f.mock.calls).toHaveLength(1)
})

test('a hidden tab is not refreshed', async () => {
  const f = stubFetch({ 'GET /api/jobs?limit=50': res(page([5], 'running')) })
  visibility('hidden')
  render(<ListProbe filter="" />)
  await flush()
  await tick(REFRESH_MS * 2)
  expect(f.mock.calls).toHaveLength(1)
})

test('a failed refresh is an error beside the rows already held', async () => {
  let n = 0
  stubFetch({
    'GET /api/jobs?limit=50': () => {
      n += 1
      return n === 1 ? res(page([5], 'running')) : res({ code: 'internal', message: 'db down' }, 500)
    },
  })
  render(<ListProbe filter="" />)
  await flush()
  expect(screen.getByTestId('list')).toHaveTextContent('5:running')
  await tick()
  expect(screen.getByTestId('list')).toHaveTextContent('loaded|5:running|more=false|paging=false|err=db down')
})

test('useJob loads one job, and its 404 is notFound rather than a mystery failure', async () => {
  stubFetch({
    'GET /api/jobs/7': res(job(7)),
    'GET /api/jobs/8': res({ code: 'not_found', message: 'no such job' }, 404),
  })
  const view = render(<JobProbe id={7} />)
  expect(screen.getByTestId('job')).toHaveTextContent('loading|')
  await flush()
  expect(screen.getByTestId('job')).toHaveTextContent('loaded|7:succeeded|nf=false|err=')

  view.rerender(<JobProbe id={8} />)
  await flush()
  expect(screen.getByTestId('job')).toHaveTextContent('loaded|none|nf=true|err=no such job')
})

test('useJob re-reads a running job every ten seconds, then stops at a terminal status', async () => {
  let n = 0
  const f = stubFetch({
    'GET /api/jobs/7': () => {
      n += 1
      return n === 1 ? res(job(7, 'running')) : res(job(7, 'succeeded'))
    },
  })
  render(<JobProbe id={7} />)
  await flush()
  expect(screen.getByTestId('job')).toHaveTextContent('7:running')
  await tick()
  expect(screen.getByTestId('job')).toHaveTextContent('7:succeeded')
  await tick(REFRESH_MS * 2)
  expect(f.mock.calls).toHaveLength(2)
})

test('useJob keeps the job on screen when a reload fails, and reload asks again', async () => {
  let n = 0
  const f = stubFetch({
    'GET /api/jobs/7': () => {
      n += 1
      return n === 1 ? res(job(7)) : res({ code: 'internal', message: 'tailer down' }, 500)
    },
  })
  render(<JobProbe id={7} />)
  await flush()
  expect(screen.getByTestId('job')).toHaveTextContent('7:succeeded')

  await act(async () => { one.reload() })
  await flush()
  expect(screen.getByTestId('job')).toHaveTextContent('7:succeeded|nf=false|err=tailer down')
  expect(f.mock.calls).toHaveLength(2)
})
