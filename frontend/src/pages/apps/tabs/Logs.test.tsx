import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { FakeEventSource, res, stubEventSource, stubFrames, stubFetch } from '../../../test/helpers'
import { Logs, MAX_LINES } from './Logs'

let ES: ReturnType<typeof stubEventSource>
let frames: ReturnType<typeof stubFrames>
beforeEach(() => {
  ES = stubEventSource()
  frames = stubFrames()
})
afterEach(() => vi.unstubAllGlobals())

const app = {
  id: 'sonarr', name: 'Sonarr',
  containers: [{ name: 'cs-sonarr', state: 'running' }, { name: 'cs-sonarr-db', state: 'running' }],
} as Schemas['AppDetail']
const log = (line: string, stream = 'stdout', truncated = false) => ({ type: 'log', stream, line, truncated })
const last = () => ES.instances[ES.instances.length - 1]
const emit = (es: FakeEventSource, ...evs: unknown[]) => act(() => { evs.forEach((e) => es.emit(e)) })
const flush = () => frames.run()

test('opens the main container, marks stderr and a truncated line', async () => {
  render(<Logs app={app} />)
  expect(last().url).toBe('/api/apps/sonarr/logs?container=main&tail=200&follow=true')
  await emit(last(), log('plain line'), log('boom', 'stderr'), log('cut here', 'stdout', true))
  flush()
  expect(screen.getByText('boom').closest('.log-row')).toHaveAttribute('data-stream', 'stderr')
  expect(screen.getByText('plain line').closest('.log-row')).toHaveAttribute('data-stream', 'stdout')
  expect(screen.getByText('(truncated)')).toBeInTheDocument() // LogView's meta form
})

test('switching the container closes the old stream and opens the sidecar', async () => {
  render(<Logs app={app} />)
  const first = last()
  await emit(first, log('old line'))
  flush()
  await userEvent.selectOptions(screen.getByLabelText('Container'), 'db')
  expect(first.close).toHaveBeenCalled()
  expect(last().url).toContain('container=db')
  expect(screen.queryByText('old line')).not.toBeInTheDocument()
})

test('the tail choice reopens the stream', async () => {
  render(<Logs app={app} />)
  await userEvent.selectOptions(screen.getByLabelText('Tail'), '1000')
  expect(last().url).toContain('tail=1000')
  expect(ES.instances).toHaveLength(2)
})

test('pause holds new lines and resume shows them in order', async () => {
  render(<Logs app={app} />)
  const es = last()
  await emit(es, log('one'))
  flush()
  await userEvent.click(screen.getByRole('button', { name: 'Pause' }))
  await emit(es, log('two'), log('three'))
  flush()
  expect(screen.queryByText('two')).not.toBeInTheDocument()
  expect(es.close).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Resume' }))
  expect(screen.getByLabelText('Log of main').textContent).toContain('onetwothree')
  await emit(es, log('four'))
  flush()
  expect(screen.getByText('four')).toBeInTheDocument()
})

test('keeps only the last MAX_LINES lines', async () => {
  render(<Logs app={app} />)
  await emit(last(), ...Array.from({ length: MAX_LINES + 5 }, (_, i) => log(`row${i}`)))
  flush()
  const box = screen.getByLabelText('Log of main')
  const rows = box.querySelectorAll('.log-row')
  expect(rows).toHaveLength(MAX_LINES)
  expect(rows[0]).toHaveTextContent('row5')
  expect(MAX_LINES).toBe(2000)
})

test('end and error events finish the stream and say so', async () => {
  const { unmount } = render(<Logs app={app} />)
  const es = last()
  await emit(es, log('x'), { type: 'end' })
  expect(screen.getByRole('status')).toHaveTextContent('End of log.')
  expect(es.close).toHaveBeenCalled()
  unmount()
  render(<Logs app={app} />)
  await emit(last(), { type: 'error', message: 'the container log could not be read' })
  expect(screen.getByRole('alert')).toHaveTextContent('the container log could not be read')
})

test('a refused stream reports the 429 limit and does not retry', async () => {
  const f = stubFetch({
    'GET /api/apps/sonarr/logs?container=main&tail=0&follow=false':
      res({ code: 'rate_limited', message: 'too many open log streams', detail: { limit: 8 } }, 429),
  })
  render(<Logs app={app} />)
  const es = last()
  es.readyState = 2
  await act(async () => { es.onerror?.() })
  expect(await screen.findByRole('alert')).toHaveTextContent('Too many log streams open (limit 8)')
  expect(f).toHaveBeenCalledTimes(1)
  expect(ES.instances).toHaveLength(1)
})

test('closes the stream on unmount', () => {
  const { unmount } = render(<Logs app={app} />)
  const es = last()
  unmount()
  expect(es.close).toHaveBeenCalled()
})

const raw = (es: FakeEventSource, data: string) => act(() => es.onmessage?.({ data } as MessageEvent<string>))

test('a malformed event is skipped and the log keeps updating', async () => {
  render(<Logs app={app} />)
  const es = last()
  await emit(es, log('before'))
  raw(es, '{"type":"log","line":"cut')
  raw(es, 'null')
  await emit(es, log('after'))
  flush()
  expect(screen.getByLabelText('Log of main').textContent).toBe('beforeafter')
  expect(screen.queryByRole('alert')).toBeNull()
  expect(es.close).not.toHaveBeenCalled()
})

test('three bad events in a row end the stream with a visible error; a good one resets the count', async () => {
  render(<Logs app={app} />)
  const es = last()
  raw(es, 'x')
  raw(es, 'x')
  await emit(es, log('fine'))
  raw(es, 'x')
  raw(es, 'x')
  expect(screen.queryByRole('alert')).toBeNull()
  raw(es, 'x')
  expect(screen.getByRole('alert')).toHaveTextContent('The stream sent data that could not be read')
  expect(es.close).toHaveBeenCalled()
  expect(ES.instances).toHaveLength(1) // closed, not reopened or retried
  flush()
  expect(screen.getByLabelText('Log of main').textContent).toBe('fine')
})

test('a dropped stream says it is reconnecting, reopens after a delay and shows the fresh tail once', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  try {
    render(<Logs app={app} />)
    await emit(last(), log('before'))
    flush()
    expect(screen.getByText('before')).toBeInTheDocument()
    act(() => { last().onerror?.() })
    expect(screen.getByRole('status')).toHaveTextContent('Connection lost. Reconnecting...')
    expect(ES.instances).toHaveLength(1)
    act(() => { vi.advanceTimersByTime(1000) })
    expect(ES.instances).toHaveLength(2)
    expect(last().url).toBe('/api/apps/sonarr/logs?container=main&tail=200&follow=true')
    await emit(last(), log('before'), log('after'))
    flush()
    expect(screen.getAllByText('before')).toHaveLength(1)
    expect(screen.getByText('after')).toBeInTheDocument()
    expect(screen.queryByText('Connection lost. Reconnecting...')).not.toBeInTheDocument()
  } finally {
    vi.useRealTimers()
  }
})
