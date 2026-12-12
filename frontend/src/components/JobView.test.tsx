import { act, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { POLL_MS, RECONNECT_MS } from '../api/jobs'
import { UNREADABLE } from '../api/sse'
import { res, stubEventSource, stubFetch, stubFrames } from '../test/helpers'
import { JobView } from './JobView'

let ES: ReturnType<typeof stubEventSource>
beforeEach(() => {
  ES = stubEventSource()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

test('the status is a badge and progress a labelled meter that goes away when the job ends', () => {
  render(<JobView jobId={3} />)
  expect(screen.getByText('waiting')).toHaveClass('badge')
  const es = ES.instances[0]
  act(() => {
    es.emit({ type: 'status', status: 'running' })
    es.emit({ type: 'progress', pct: 40 })
  })
  expect(screen.getByText('running')).toHaveAttribute('data-tone', 'accent')
  const meter = screen.getByRole('meter', { name: 'Job 3 progress' })
  expect(meter).toHaveAttribute('aria-valuenow', '40')
  expect(screen.getByText('40%')).toBeInTheDocument()
  act(() => es.emit({ type: 'status', status: 'failed' }))
  expect(screen.queryByRole('meter')).toBeNull()
  expect(screen.getByText('failed')).toHaveAttribute('data-tone', 'fail')
  expect(screen.getByRole('status')).toHaveTextContent('Job failed.')
})

// WP-330b: the reader giving up (WP-318) is a closed stream, so it is reopened and the job asked about before the
// view reports anything; when nothing works, the reader's own text is still the one shown, not the generic line.
test('an unreadable stream reports its own problem instead of the generic lost-connection line', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
  stubFetch({ 'GET /api/jobs/4': res({ code: 'internal', message: 'boom' }, 500) })
  render(<JobView jobId={4} />)
  const garble = (es: (typeof ES.instances)[number]) => act(() => {
    for (let i = 0; i < 3; i++) es.onmessage?.({ data: 'not json' } as MessageEvent<string>)
  })
  const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
  garble(ES.instances[0])
  expect(ES.instances[0].close).toHaveBeenCalled()
  expect(screen.queryByRole('alert')).toBeNull()
  for (let i = 0; i < RECONNECT_MS.length; i++) {
    await advance(RECONNECT_MS[i])
    garble(ES.instances[i + 1])
  }
  await advance(POLL_MS * 3)
  expect(screen.getByRole('alert')).toHaveTextContent(UNREADABLE)
  expect(screen.queryByText(/connection was lost/)).toBeNull()
})

/* WP-2: the named steps in order with the last one marked as running, and the health gate's live line. */
test('the log names the steps so far and the health gate\'s live result', () => {
  const frames = stubFrames()
  render(<JobView jobId={11} />)
  const es = ES.instances[0]
  const say = (line: string) => act(() => es.emit({ type: 'log', line }))
  act(() => es.emit({ type: 'status', status: 'running' }))
  say('-- pull')
  say('-- up')
  say('-- health gate')
  say('waiting for sonarr: HTTP 502')
  frames.run()
  const steps = screen.getByRole('list', { name: 'Job steps' })
  expect(within(steps).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['pull', 'up', 'health gate'])
  expect(within(steps).getByText('health gate')).toHaveAttribute('aria-current', 'step')
  expect(screen.getByRole('status', { name: 'Health gate' })).toHaveTextContent('Health gate: HTTP 502')
  say('health probe HTTP 200 on / after 12s')
  say('health gate passed')
  frames.run()
  expect(screen.getByRole('status', { name: 'Health gate' })).toHaveTextContent('Health gate passed after 12s.')
  act(() => es.emit({ type: 'status', status: 'succeeded' }))
  expect(screen.getByRole('status', { name: 'Health gate' })).toHaveTextContent('Health gate passed after 12s.')
  expect(within(steps).getByText('health gate')).not.toHaveAttribute('aria-current')
})
