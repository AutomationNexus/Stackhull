import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { JobView } from '../components/JobView'
import { res, stubEventSource, stubFetch, stubFrames } from '../test/helpers'
import { POLL_MS, RECONNECT_MS } from './jobs'

let ES: ReturnType<typeof stubEventSource>
let frames: ReturnType<typeof stubFrames>
const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')
beforeEach(() => {
  ES = stubEventSource()
  frames = stubFrames()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
  else Reflect.deleteProperty(document, 'visibilityState')
})

type Fake = InstanceType<typeof ES>

const job = (over: Record<string, unknown> = {}) => ({
  id: 2, kind: 'app.install', status: 'running', progress: null, error: null, actor: 'operator', app_id: null,
  created_at: '2026-12-04T10:00:00Z', started_at: '2026-12-04T10:00:01Z', finished_at: null, ...over,
})

/** Timers the code under test sets; rAF stays the queue `stubFrames` gave us. */
const fakeTimers = () => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
/** The browser gave up on the stream: CLOSED, without a terminal status. */
const drop = (es: Fake) => {
  es.readyState = 2
  act(() => { es.onerror?.() })
}
/** The reader gave up on the stream (WP-318): three unreadable frames in a row. */
const garble = (es: Fake) => act(() => {
  for (let i = 0; i < 3; i += 1) es.onmessage?.({ data: 'not json' } as MessageEvent<string>)
})
/** Every reconnect (1 s, 2 s, 4 s) and the stream after it ends badly, so the view is left polling. */
async function exhaust(kill: (es: Fake) => void) {
  kill(ES.instances[0])
  for (let i = 0; i < RECONNECT_MS.length; i += 1) {
    await tick(RECONNECT_MS[i])
    kill(ES.instances[i + 1])
  }
}
const asking = (fn: ReturnType<typeof stubFetch>) => fn.mock.calls.filter((c) => c[0] === '/api/jobs/2').length

test('opens the job stream, appends lines in order and closes on a terminal state', () => {
  const onEnd = vi.fn()
  render(<JobView jobId={7} onEnd={onEnd} />)
  const es = ES.instances[0]
  expect(es.url).toBe('/api/jobs/7/events')
  act(() => {
    es.emit({ type: 'status', status: 'running' })
    es.emit({ type: 'log', line: 'first' })
    es.emit({ type: 'log', line: 'second' })
  })
  frames.run()
  const log = screen.getByRole('log', { name: 'Log of job 7' })
  expect(log.querySelectorAll('.log-row')).toHaveLength(2)
  expect(log.textContent).toContain('first')
  expect(log.textContent).toContain('second')
  expect(es.close).not.toHaveBeenCalled()
  act(() => es.emit({ type: 'status', status: 'succeeded' }))
  expect(es.close).toHaveBeenCalledOnce()
  expect(screen.getByRole('status')).toHaveTextContent('Finished successfully')
  expect(onEnd).toHaveBeenCalledWith('succeeded')
  expect(ES.instances).toHaveLength(1) // never reopened
})

test('closes on unmount', () => {
  const { unmount } = render(<JobView jobId={1} />)
  unmount()
  expect(ES.instances[0].close).toHaveBeenCalled()
})

test('a stream the browser retries by itself is not an error and is not reconnected by hand', async () => {
  fakeTimers()
  const fetchFn = stubFetch({})
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  act(() => ES.instances[0].onerror?.()) // readyState is still OPEN/CONNECTING
  await tick(60_000)
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.queryByRole('status')).toBeNull()
  expect(ES.instances).toHaveLength(1)
  expect(fetchFn).not.toHaveBeenCalled()
  expect(onEnd).not.toHaveBeenCalled()
})

test('a new job id starts a clean view', () => {
  const { rerender } = render(<JobView jobId={1} />)
  act(() => ES.instances[0].emit({ type: 'log', line: 'old' }))
  rerender(<JobView jobId={2} />)
  expect(ES.instances[1].url).toBe('/api/jobs/2/events')
  expect(screen.getByRole('log').textContent).toBe('')
})

/** The text of each line in the job's log pane, in order (the pane renders one `.log-row` per line, WP-329). */
const rows = () => [...screen.getByRole('log').querySelectorAll('.log-row')].map((r) => r.textContent)

const bad = (es: { onmessage: ((e: MessageEvent<string>) => void) | null }, data = '{"type":"log"') =>
  act(() => es.onmessage?.({ data } as MessageEvent<string>))

test('a malformed event is skipped and the view keeps updating', () => {
  render(<JobView jobId={5} />)
  const es = ES.instances[0]
  act(() => es.emit({ type: 'log', line: 'one' }))
  bad(es)
  bad(es, 'not json')
  act(() => es.emit({ type: 'log', line: 'two' }))
  frames.run()
  expect(rows()).toEqual(['one', 'two'])
  expect(screen.queryByRole('alert')).toBeNull()
  expect(es.close).not.toHaveBeenCalled()
})

test('three bad events in a row close the stream and say so; a good one between resets the count', async () => {
  fakeTimers()
  stubFetch({ 'GET /api/jobs/6': () => res({ code: 'internal', message: 'boom' }, 500) })
  render(<JobView jobId={6} />)
  const es = ES.instances[0]
  bad(es)
  bad(es)
  act(() => es.emit({ type: 'log', line: 'ok' }))
  bad(es)
  bad(es)
  expect(screen.queryByRole('alert')).toBeNull()
  bad(es) // the third in a row: the reader gives up and closes this stream
  expect(es.close).toHaveBeenCalledOnce()
  frames.run()
  expect(rows()).toEqual(['ok']) // what was read stays
  // WP-330b: a lost stream is now retried and then the job is polled, so the reader's reason is
  // shown only after three failed checks (a refused session is still not retried). It says what
  // actually went wrong rather than the generic connection-lost text.
  await exhaust(garble)
  await tick(POLL_MS * 3)
  expect(screen.getByRole('alert')).toHaveTextContent('The stream sent data that could not be read.')
})

test('a normal end never reconnects and never polls', async () => {
  fakeTimers()
  const fetchFn = stubFetch({})
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  act(() => {
    ES.instances[0].emit({ type: 'status', status: 'running' })
    ES.instances[0].emit({ type: 'status', status: 'succeeded' })
  })
  await tick(60_000)
  expect(ES.instances).toHaveLength(1)
  expect(fetchFn).not.toHaveBeenCalled()
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('succeeded')
  expect(vi.getTimerCount()).toBe(0)
})

test('a closed stream is reopened 3 times (1 s, 2 s, 4 s), then the job is polled every 2 s until it ends', async () => {
  fakeTimers()
  let state = 'running'
  const fetchFn = stubFetch({ 'GET /api/jobs/2': () => res(job({ status: state })) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)

  drop(ES.instances[0])
  expect(screen.queryByRole('alert')).toBeNull() // reconnecting is not an error
  await tick(RECONNECT_MS[0] - 1)
  expect(ES.instances).toHaveLength(1)
  await tick(1)
  expect(ES.instances).toHaveLength(2) // after 1 s
  expect(ES.instances[1].url).toBe('/api/jobs/2/events') // a new EventSource on the same URL
  expect(ES.instances[0].close).toHaveBeenCalled()
  drop(ES.instances[1])
  await tick(RECONNECT_MS[1])
  expect(ES.instances).toHaveLength(3) // 2 s later
  drop(ES.instances[2])
  await tick(RECONNECT_MS[2] - 1)
  expect(ES.instances).toHaveLength(3)
  await tick(1)
  expect(ES.instances).toHaveLength(4) // 4 s later: the third and last reconnect
  expect(screen.queryByRole('status')).toBeNull() // still live, nothing to apologise for

  drop(ES.instances[3])
  expect(screen.getByRole('status')).toHaveTextContent('Live log lost - checking the job status...')
  expect(screen.queryByRole('alert')).toBeNull()
  await tick(0)
  const polls = asking(fetchFn)
  await tick(POLL_MS)
  expect(asking(fetchFn)).toBe(polls + 1)
  await tick(POLL_MS)
  expect(asking(fetchFn)).toBe(polls + 2)
  expect(ES.instances).toHaveLength(4) // the budget is three reconnects
  expect(onEnd).not.toHaveBeenCalled()

  state = 'succeeded'
  await tick(POLL_MS)
  expect(screen.getByText('Finished successfully.')).toBeInTheDocument()
  expect(screen.queryByText(/Live log lost/)).toBeNull()
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('succeeded')
  const settled = asking(fetchFn)
  await tick(60_000)
  expect(asking(fetchFn)).toBe(settled) // terminal: polling stopped
  expect(vi.getTimerCount()).toBe(0)
  expect(onEnd).toHaveBeenCalledOnce()
})

test('a reconnect replaces the lines with the replay; nothing is shown twice', async () => {
  fakeTimers()
  stubFetch({ 'GET /api/jobs/2': () => res(job()) })
  render(<JobView jobId={2} />)
  act(() => {
    ES.instances[0].emit({ type: 'log', line: 'one' })
    ES.instances[0].emit({ type: 'log', line: 'two' })
  })
  frames.run()
  expect(screen.getByRole('log').querySelectorAll('.log-row')).toHaveLength(2)
  drop(ES.instances[0])
  await tick(RECONNECT_MS[0])
  frames.run()
  expect(screen.getByRole('log').querySelectorAll('.log-row')).toHaveLength(0) // the old connection's lines are gone
  act(() => {
    for (const line of ['one', 'two', 'three']) ES.instances[1].emit({ type: 'log', line })
  })
  frames.run()
  const rows = [...screen.getByRole('log').querySelectorAll('.log-row')]
  expect(rows).toHaveLength(3)
  expect(rows.map((r) => r.textContent)).toEqual([expect.stringContaining('one'), expect.stringContaining('two'), expect.stringContaining('three')])
})

test('a reconnect that works ends normally and the job is not polled', async () => {
  fakeTimers()
  const fetchFn = stubFetch({ 'GET /api/jobs/2': () => res(job()) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  drop(ES.instances[0])
  await tick(RECONNECT_MS[0])
  act(() => ES.instances[1].emit({ type: 'status', status: 'failed' }))
  await tick(60_000)
  expect(screen.getByText('Job failed.')).toBeInTheDocument()
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('failed')
  expect(asking(fetchFn)).toBe(1) // only the one check made before the first reconnect
  expect(ES.instances).toHaveLength(2)
})

test('polling that finds a failed job shows its error and ends once', async () => {
  fakeTimers()
  stubFetch({ 'GET /api/jobs/2': () => res(job({ status: 'failed', error: 'no space left' })) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  await exhaust(drop)
  await tick(0)
  expect(screen.getByRole('status')).toHaveTextContent('Job failed. no space left')
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('failed')
})

test('three failed polls in a row report the lost log; onEnd fires once with a status that is not a success', async () => {
  fakeTimers()
  const fetchFn = stubFetch({ 'GET /api/jobs/2': () => res({ code: 'internal', message: 'boom' }, 500) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  await exhaust(drop)
  await tick(0)
  expect(screen.getByRole('status')).toHaveTextContent('Live log lost')
  expect(screen.queryByRole('alert')).toBeNull() // one failed poll is not enough
  await tick(POLL_MS)
  expect(screen.queryByRole('alert')).toBeNull()
  await tick(POLL_MS)
  expect(screen.getByRole('alert')).toHaveTextContent('The live log connection was lost.')
  expect(screen.queryByText(/Live log lost/)).toBeNull()
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('running')
  const calls = fetchFn.mock.calls.length
  await tick(60_000)
  expect(fetchFn.mock.calls.length).toBe(calls) // it stopped asking
  expect(onEnd).toHaveBeenCalledOnce()
  expect(vi.getTimerCount()).toBe(0)
})

test('a poll that works resets the count of failures', async () => {
  fakeTimers()
  const answers = [500, 500, 200, 500, 500, 200]
  let n = 0
  stubFetch({
    'GET /api/jobs/2': () => {
      const status = n < answers.length ? answers[n] : 200
      n += 1
      return status === 200 ? res(job()) : res({ code: 'internal', message: 'boom' }, 500)
    },
  })
  render(<JobView jobId={2} />)
  await exhaust(drop) // the probe is answer 0, the first poll answer 1
  await tick(POLL_MS * 5)
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByRole('status')).toHaveTextContent('Live log lost')
})

test('after the reader gives up on unreadable frames the job is polled until it ends (give-up)', async () => {
  fakeTimers()
  let state = 'running'
  stubFetch({ 'GET /api/jobs/2': () => res(job({ status: state, error: state === 'failed' ? 'bad image' : null })) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  garble(ES.instances[0])
  expect(screen.queryByRole('alert')).toBeNull() // the give-up is a closed stream, not yet a verdict
  await exhaust(garble)
  await tick(0)
  expect(screen.getByRole('status')).toHaveTextContent('Live log lost')
  expect(screen.queryByRole('alert')).toBeNull()
  state = 'failed'
  await tick(POLL_MS)
  expect(screen.getByRole('status')).toHaveTextContent('Job failed. bad image')
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('failed')
})

test('after the reader gives up and the polls fail the page is usable and the failure is shown', async () => {
  fakeTimers()
  stubFetch({ 'GET /api/jobs/2': () => res({ code: 'internal', message: 'boom' }, 500) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  garble(ES.instances[0])
  await exhaust(garble)
  await tick(POLL_MS * 3)
  // The reader knows more than "closed" here, so its own reason is the one shown.
  expect(screen.getByRole('alert')).toHaveTextContent('The stream sent data that could not be read.')
  expect(screen.queryByText(/Live log lost/)).toBeNull()
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('running')
  await tick(60_000)
  expect(onEnd).toHaveBeenCalledOnce()
})

test.each([401, 403])('a %i is not retried: no reconnect, no polling, the failure is shown at once', async (status) => {
  fakeTimers()
  const fetchFn = stubFetch({ 'GET /api/jobs/2': () => res({ code: 'forbidden', message: 'no' }, status) })
  const onEnd = vi.fn()
  render(<JobView jobId={2} onEnd={onEnd} />)
  drop(ES.instances[0])
  await tick(1)
  expect(screen.getByRole('alert')).toHaveTextContent('The live log connection was lost.')
  await tick(60_000)
  expect(ES.instances).toHaveLength(1)
  expect(asking(fetchFn)).toBe(1) // the one check that found the refusal
  expect(screen.queryByText(/Live log lost/)).toBeNull()
  expect(onEnd).toHaveBeenCalledExactlyOnceWith('running')
})

test('a hidden tab is not polled; it is asked again when the tab shows', async () => {
  fakeTimers()
  const fetchFn = stubFetch({ 'GET /api/jobs/2': () => res(job()) })
  render(<JobView jobId={2} />)
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' })
  await exhaust(drop)
  await tick(POLL_MS * 5)
  expect(asking(fetchFn)).toBe(1) // the probe before the first reconnect, nothing since
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
  await tick(POLL_MS)
  expect(asking(fetchFn)).toBe(2)
})

test('unmounting while polling aborts the request, closes the stream and leaves no timer behind', async () => {
  fakeTimers()
  const fetchFn = stubFetch({ 'GET /api/jobs/2': () => res(job()) })
  const { unmount } = render(<JobView jobId={2} />)
  await exhaust(drop)
  await tick(POLL_MS)
  const polls = asking(fetchFn)
  const signal = fetchFn.mock.calls.filter((c) => c[0] === '/api/jobs/2').at(-1)?.[1]?.signal
  expect(signal?.aborted).toBe(false)
  unmount()
  expect(signal?.aborted).toBe(true)
  expect(ES.instances.every((es) => es.close.mock.calls.length > 0)).toBe(true)
  expect(vi.getTimerCount()).toBe(0)
  await tick(60_000)
  expect(asking(fetchFn)).toBe(polls)
})

test('unmounting while a reconnect is waiting never opens the stream again', async () => {
  fakeTimers()
  stubFetch({ 'GET /api/jobs/2': () => res(job()) })
  const { unmount } = render(<JobView jobId={2} />)
  drop(ES.instances[0])
  unmount()
  expect(vi.getTimerCount()).toBe(0)
  await tick(60_000)
  expect(ES.instances).toHaveLength(1)
})

// Audit: `jobs.progress` is a column that defaults to 0, so a poll must not turn "never reported" into "0%".
test('polled progress of 0 shows no meter for a job whose stream never reported any', async () => {
  fakeTimers()
  stubFetch({ 'GET /api/jobs/2': () => res(job({ progress: 0 })) })
  render(<JobView jobId={2} />)
  await exhaust(drop)
  await tick(0)
  expect(screen.getByRole('status')).toHaveTextContent('Live log lost')
  expect(screen.queryByRole('meter')).toBeNull()
})

test('while polling, the progress the stream reported is kept unless the job reports more than 0', async () => {
  fakeTimers()
  let pct = 0
  stubFetch({ 'GET /api/jobs/2': () => res(job({ progress: pct })) })
  render(<JobView jobId={2} />)
  await exhaust((es) => {
    if (es === ES.instances[3]) act(() => es.emit({ type: 'progress', pct: 40 }))
    drop(es)
  })
  await tick(0)
  expect(screen.getByRole('meter', { name: 'Job 2 progress' })).toHaveAttribute('aria-valuenow', '40') // not reset to 0
  pct = 65
  await tick(POLL_MS)
  expect(screen.getByRole('meter', { name: 'Job 2 progress' })).toHaveAttribute('aria-valuenow', '65')
})
