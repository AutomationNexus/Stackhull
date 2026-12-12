import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { useLogStream, type LogStream, type LogStreamOptions } from './useLogStream'
import { stubEventSource, stubFrames } from '../test/helpers'

let ES: ReturnType<typeof stubEventSource>
beforeEach(() => { ES = stubEventSource() })
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

function Probe({ url, opts, onState, onRender }: {
  url: string | null
  opts?: LogStreamOptions
  onState: (s: LogStream) => void
  onRender?: () => void
}) {
  onRender?.()
  const stream = useLogStream(url, opts)
  onState(stream)
  return null
}

const emit = (es: InstanceType<typeof ES>, ...events: unknown[]) => act(() => { events.forEach((e) => es.emit(e)) })
const raw = (es: InstanceType<typeof ES>, data: string) => act(() => { es.onmessage?.({ data } as MessageEvent<string>) })

test('100 frames in one tick commit once (one animation frame)', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  let renders = 0
  render(<Probe url="/api/apps/a/logs?container=main&tail=200&follow=true" opts={{ cap: 2000 }}
    onState={(s) => { state = s }} onRender={() => { renders += 1 }} />)
  const es = ES.instances[0]
  const before = state!
  emit(es, ...Array.from({ length: 100 }, (_, i) => ({ type: 'log', line: `row${i}` })))
  expect(state!.lines).toHaveLength(0) // buffered, not committed
  expect(frames.pending()).toBe(1)
  frames.run()
  expect(state!.lines).toHaveLength(100)
  expect(state!.lines[0].text).toBe('row0')
  expect(before.lines).toHaveLength(0)
  expect(renders).toBe(2) // the first render, then one commit for the whole batch
})

test('the 250 ms timer flushes when rAF never fires (a hidden tab)', () => {
  vi.stubGlobal('requestAnimationFrame', undefined)
  vi.useFakeTimers()
  let state: LogStream | null = null
  render(<Probe url="/stream" onState={(s) => { state = s }} />)
  emit(ES.instances[0], { type: 'log', line: 'held' })
  expect(state!.lines).toHaveLength(0)
  act(() => { vi.advanceTimersByTime(250) })
  expect(state!.lines).toHaveLength(1)
})

test('a malformed frame is skipped and the stream continues; three in a row end it', () => {
  let state: LogStream | null = null
  const frames = stubFrames()
  render(<Probe url="/stream" opts={{ kind: 'job' }} onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  raw(es, 'not json')
  raw(es, '{"type":"log","line":42}')
  frames.run()
  expect(es.close).not.toHaveBeenCalled()
  emit(es, { type: 'log', line: 'still here' })
  frames.run()
  expect(state!.lines[0]?.text).toBe('still here')
  raw(es, '{}')
  raw(es, '{"type":"log","line":null}')
  raw(es, '[]')
  expect(es.close).toHaveBeenCalled()
  expect(state!.problem).toBe('The stream sent data that could not be read.')
  expect(state!.failed).toBe(true)
})

test('job lines are capped with a dropped count', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  render(<Probe url="/api/jobs/1/events" opts={{ cap: 5000, kind: 'job' }} onState={(s) => { state = s }} />)
  emit(ES.instances[0], ...Array.from({ length: 6000 }, (_, i) => ({ type: 'log', line: `j${i}` })))
  frames.run()
  expect(state!.lines).toHaveLength(5000)
  expect(state!.dropped).toBe(1000)
  expect(state!.lines[0].text).toBe('j1000')
  expect(state!.lines[4999].text).toBe('j5999')
})

test('ids are a running counter, never reset and never an index', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  render(<Probe url="/stream" onState={(s) => { state = s }} />)
  emit(ES.instances[0], { type: 'log', line: 'a' }, { type: 'log', line: 'b' })
  frames.run()
  const ids = state!.lines.map((l) => l.id)
  expect(ids[1]).toBe(ids[0] + 1)
})

test('pause holds lines in a capped buffer and resume shows them in order', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  const { rerender } = render(<Probe url="/stream" opts={{ paused: true }} onState={(s) => { state = s }} />)
  emit(ES.instances[0], { type: 'log', line: 'one' }, { type: 'log', line: 'two' })
  expect(state!.lines).toHaveLength(0)
  rerender(<Probe url="/stream" opts={{ paused: false }} onState={(s) => { state = s }} />)
  expect(state!.lines.map((l) => l.text)).toEqual(['one', 'two'])
  void frames
})

test('a paused buffer over the cap keeps the newest lines and counts the rest as dropped', () => {
  let state: LogStream | null = null
  const { rerender } = render(<Probe url="/stream" opts={{ paused: true, cap: 10 }} onState={(s) => { state = s }} />)
  emit(ES.instances[0], ...Array.from({ length: 25 }, (_, i) => ({ type: 'log', line: `row${i}` })))
  expect(state!.lines).toHaveLength(0)
  rerender(<Probe url="/stream" opts={{ paused: false, cap: 10 }} onState={(s) => { state = s }} />)
  expect(state!.lines.map((l) => l.text)).toEqual(Array.from({ length: 10 }, (_, i) => `row${15 + i}`))
  expect(state!.dropped).toBe(15)
})

test('an app end frame closes the stream; an error frame reports its message', () => {
  let state: LogStream | null = null
  render(<Probe url="/stream" onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  emit(es, { type: 'end' })
  expect(es.close).toHaveBeenCalled()
  expect(state!.ended).toBe(true)

  render(<Probe url="/stream2" onState={(s) => { state = s }} />)
  emit(ES.instances[1], { type: 'error', message: 'cannot read' })
  expect(state!.problem).toBe('cannot read')
})

test('an app stream close asks the probe why', async () => {
  let state: LogStream | null = null
  const probe = vi.fn(async () => 'too many streams')
  render(<Probe url="/stream" opts={{ probe }} onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  es.readyState = 2
  await act(async () => { es.onerror?.() })
  expect(probe).toHaveBeenCalledWith('/stream')
  expect(state!.problem).toBe('too many streams')
})

test('a job stream keeps status, progress and a terminal done', () => {
  let state: LogStream | null = null
  render(<Probe url="/api/jobs/7/events" opts={{ kind: 'job' }} onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  emit(es, { type: 'status', status: 'running' }, { type: 'progress', pct: 40 }, { type: 'log', line: 'x' })
  expect(state!.status).toBe('running')
  expect(state!.progress).toBe(40)
  emit(es, { type: 'status', status: 'succeeded' })
  expect(state!.done).toBe(true)
  expect(es.close).toHaveBeenCalled()
})

test('a closed job stream without a terminal state is a failure', () => {
  let state: LogStream | null = null
  render(<Probe url="/api/jobs/8/events" opts={{ kind: 'job' }} onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  es.readyState = 2
  act(() => { es.onerror?.() })
  expect(state!.failed).toBe(true)
})

test('a URL change starts empty and a null URL opens nothing', () => {
  let state: LogStream | null = null
  const { rerender } = render(<Probe url="/a" onState={(s) => { state = s }} />)
  emit(ES.instances[0], { type: 'log', line: 'old' })
  rerender(<Probe url="/b" onState={(s) => { state = s }} />)
  expect(state!.lines).toHaveLength(0)
  expect(ES.instances).toHaveLength(2)
  rerender(<Probe url={null} onState={(s) => { state = s }} />)
  expect(ES.instances).toHaveLength(2)
})

test('a new attempt opens a new connection to the same URL and starts the lines over', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  const { rerender } = render(<Probe url="/api/jobs/3/events" opts={{ kind: 'job', attempt: 0 }} onState={(s) => { state = s }} />)
  emit(ES.instances[0], { type: 'log', line: 'a' }, { type: 'log', line: 'b' })
  frames.run()
  expect(state!.lines.map((l) => l.text)).toEqual(['a', 'b'])

  rerender(<Probe url="/api/jobs/3/events" opts={{ kind: 'job', attempt: 1 }} onState={(s) => { state = s }} />)
  expect(ES.instances).toHaveLength(2)
  expect(ES.instances[0].close).toHaveBeenCalled()
  expect(ES.instances[1].url).toBe('/api/jobs/3/events') // the URL itself never changes
  expect(state!.lines).toHaveLength(0) // replaced, not appended to
  emit(ES.instances[1], { type: 'log', line: 'a' }, { type: 'log', line: 'b' })
  frames.run()
  expect(state!.lines.map((l) => l.text)).toEqual(['a', 'b']) // the replay, once
})

// the daemon journal's frames carry a timestamp and a journald priority.
test('a frame with ts and priority yields an entry carrying both; one without yields undefined for both', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  render(<Probe url="/api/system/logs?source=daemon" opts={{ kind: 'daemon' }} onState={(s) => { state = s }} />)
  emit(ES.instances[0],
    { type: 'log', stream: 'daemon', line: 'timed', ts: '2026-12-05T10:20:30.123456+00:00', priority: 3 },
    { type: 'log', stream: 'stdout', line: 'plain' })
  frames.run()
  expect(state!.lines[0]).toMatchObject({ text: 'timed', ts: '2026-12-05T10:20:30.123456+00:00', priority: 3 })
  expect(state!.lines[1].ts).toBeUndefined()
  expect(state!.lines[1].priority).toBeUndefined()
})

test('a log frame with a non-string ts or a non-number priority drops the field, never the line', () => {
  const frames = stubFrames()
  let state: LogStream | null = null
  render(<Probe url="/stream" onState={(s) => { state = s }} />)
  emit(ES.instances[0],
    { type: 'log', line: 'odd', ts: 12345, priority: '3' },
    { type: 'log', line: 'nulls', ts: null, priority: null })
  frames.run()
  expect(state!.lines.map((l) => l.text)).toEqual(['odd', 'nulls'])
  for (const line of state!.lines) {
    expect(line.ts).toBeUndefined()
    expect(line.priority).toBeUndefined()
  }
})

test('a daemon stream ends on an end frame and reports an error frame message, like an app stream', () => {
  let state: LogStream | null = null
  render(<Probe url="/api/system/logs?source=daemon&tail=200&follow=true" opts={{ kind: 'daemon' }}
    onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  emit(es, { type: 'end' })
  expect(es.close).toHaveBeenCalled()
  expect(state!.ended).toBe(true)
  expect(state!.failed).toBe(false)

  render(<Probe url="/api/system/logs?source=daemon&tail=0" opts={{ kind: 'daemon' }} onState={(s) => { state = s }} />)
  emit(ES.instances[1], { type: 'error', message: 'the daemon log is not available on this host' })
  expect(ES.instances[1].close).toHaveBeenCalled()
  expect(state!.problem).toBe('the daemon log is not available on this host')
})

test('a daemon stream close asks the probe why, as an app stream does', async () => {
  let state: LogStream | null = null
  const probe = vi.fn(async () => 'too many streams')
  render(<Probe url="/api/system/logs?source=daemon" opts={{ kind: 'daemon', probe }} onState={(s) => { state = s }} />)
  const es = ES.instances[0]
  es.readyState = 2
  await act(async () => { es.onerror?.() })
  expect(probe).toHaveBeenCalledWith('/api/system/logs?source=daemon')
  expect(state!.problem).toBe('too many streams')
  expect(state!.failed).toBe(false)
})

// A dropped app or daemon stream reconnects like a job stream does: 1 s, 2 s, 4 s, each time from a fresh tail.
describe.each(['app', 'daemon'] as const)('a dropped %s stream', (kind) => {
  const url = kind === 'app' ? '/api/apps/a/logs?container=main&tail=200&follow=true' : '/api/system/logs?source=daemon&tail=200&follow=true'
  const drop = (es: InstanceType<typeof ES>) => act(() => { es.onerror?.() }) // readyState stays open: a blip, not a refusal

  test('reconnects after the configured delays with a fresh tail, then gives up through the probe', async () => {
    vi.useFakeTimers()
    const frames = stubFrames()
    const probe = vi.fn(async () => 'The log stream was interrupted.')
    let state: LogStream | null = null
    render(<Probe url={url} opts={{ kind, probe }} onState={(s) => { state = s }} />)
    emit(ES.instances[0], { type: 'log', line: 'before the blip' })
    frames.run()
    expect(state!.lines.map((l) => l.text)).toEqual(['before the blip'])

    for (const [n, delay] of [[1, 1000], [2, 2000], [3, 4000]] as const) {
      drop(ES.instances[n - 1])
      expect(ES.instances[n - 1].close).toHaveBeenCalled() // the browser's own retry would replay the tail on top
      expect(state!.reconnecting).toBe(true)
      expect(state!.problem).toBeNull()
      act(() => { vi.advanceTimersByTime(delay - 1) })
      expect(ES.instances).toHaveLength(n) // not before the delay
      act(() => { vi.advanceTimersByTime(1) })
      expect(ES.instances).toHaveLength(n + 1)
      expect(ES.instances[n].url).toBe(url) // the same address again: a fresh tail, not a resume
      expect(state!.lines).toHaveLength(0) // the buffer starts over, so the tail is not shown twice
    }

    // the budget is spent: the probe says why, and nothing reopens
    await act(async () => { ES.instances[3].onerror?.() })
    expect(probe).toHaveBeenCalledWith(url)
    expect(state!.problem).toBe('The log stream was interrupted.')
    expect(state!.reconnecting).toBe(false)
    act(() => { vi.advanceTimersByTime(60_000) })
    expect(ES.instances).toHaveLength(4)
  })

  test('a frame on the new connection ends the reconnecting state, but does not refill the budget by itself', () => {
    vi.useFakeTimers()
    const frames = stubFrames()
    let state: LogStream | null = null
    render(<Probe url={url} opts={{ kind }} onState={(s) => { state = s }} />)
    drop(ES.instances[0])
    act(() => { vi.advanceTimersByTime(1000) })
    emit(ES.instances[1], { type: 'log', line: 'tail line' })
    frames.run()
    expect(state!.reconnecting).toBe(false)
    expect(state!.lines.map((l) => l.text)).toEqual(['tail line'])
    // the tail alone does not prove the connection healthy: the next drop takes the second delay
    drop(ES.instances[1])
    act(() => { vi.advanceTimersByTime(1999) })
    expect(ES.instances).toHaveLength(2)
    act(() => { vi.advanceTimersByTime(1) })
    expect(ES.instances).toHaveLength(3)
  })

  test('a connection that stays up for a while refills the budget when it drops', () => {
    vi.useFakeTimers()
    render(<Probe url={url} opts={{ kind }} onState={() => undefined} />)
    drop(ES.instances[0]) // the first delay is spent
    act(() => { vi.advanceTimersByTime(1000) }) // the new connection opens here
    act(() => { vi.advanceTimersByTime(5000) }) // and stays up long enough to count as healthy
    drop(ES.instances[1])
    act(() => { vi.advanceTimersByTime(999) })
    expect(ES.instances).toHaveLength(2)
    act(() => { vi.advanceTimersByTime(1) }) // a later blip starts from the first delay again
    expect(ES.instances).toHaveLength(3)
  })

  test('a proxy that drops every connection right after the fresh tail spends the budget and stops', async () => {
    vi.useFakeTimers()
    const frames = stubFrames()
    const probe = vi.fn(async () => 'The log stream was interrupted.')
    let state: LogStream | null = null
    render(<Probe url={url} opts={{ kind, probe }} onState={(s) => { state = s }} />)
    // every connection relays the same tail, then dies at once: none is ever healthy
    for (const [at, delay] of [[0, 1000], [1, 2000], [2, 4000]] as const) {
      emit(ES.instances[at], { type: 'log', line: 'same tail' })
      frames.run()
      drop(ES.instances[at])
      expect(state!.reconnecting).toBe(true)
      act(() => { vi.advanceTimersByTime(delay) })
      expect(ES.instances).toHaveLength(at + 2)
    }
    emit(ES.instances[3], { type: 'log', line: 'same tail' })
    frames.run()
    await act(async () => { ES.instances[3].onerror?.() })
    expect(probe).toHaveBeenCalledOnce()
    expect(state!.problem).toBe('The log stream was interrupted.')
    expect(state!.reconnecting).toBe(false)
    act(() => { vi.advanceTimersByTime(60_000) })
    expect(ES.instances).toHaveLength(4) // the stopped state holds: nothing reopens
  })

  test('a terminal end frame closes without any retry', () => {
    vi.useFakeTimers()
    let state: LogStream | null = null
    render(<Probe url={url} opts={{ kind }} onState={(s) => { state = s }} />)
    emit(ES.instances[0], { type: 'end' })
    expect(state!.ended).toBe(true)
    drop(ES.instances[0]) // the close can still surface as an error; it must not start a reconnect
    act(() => { vi.advanceTimersByTime(60_000) })
    expect(ES.instances).toHaveLength(1)
    expect(state!.reconnecting).toBe(false)
  })

  test('leaving while it waits cancels the pending reconnect', () => {
    vi.useFakeTimers()
    const { unmount } = render(<Probe url={url} opts={{ kind }} onState={() => undefined} />)
    drop(ES.instances[0])
    unmount()
    act(() => { vi.advanceTimersByTime(60_000) })
    expect(ES.instances).toHaveLength(1)
  })
})

test('a refusal on the first connection is probed at once and never retried', async () => {
  vi.useFakeTimers()
  const probe = vi.fn(async () => 'too many streams')
  render(<Probe url="/stream" opts={{ probe }} onState={() => undefined} />)
  ES.instances[0].readyState = 2 // the browser gave up: the route answered with an error status
  await act(async () => { ES.instances[0].onerror?.() })
  expect(probe).toHaveBeenCalledOnce()
  act(() => { vi.advanceTimersByTime(60_000) })
  expect(ES.instances).toHaveLength(1)
})
