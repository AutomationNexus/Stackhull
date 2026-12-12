/* The stack plan hook: when the banner shows, and that a Dismiss sticks even when this hook's own read
   still says "live" for a moment because the progress view saw the plan end first. */
import { act, renderHook, waitFor } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../test/helpers'
import { emptyPlan, planRow } from '../test/stacks'
import { planLive, useStackPlan } from './useStackPlan'

afterEach(() => vi.unstubAllGlobals())

const LIVE = { rows: [planRow('heimdall', 'running', 0)], job_id: 3, stack: 'manage' }
const ENDED = { rows: [planRow('heimdall', 'succeeded', 0)], job_id: null, stack: 'manage' }

/** A server whose plan is whatever `server.plan` holds; `reads` counts the requests. */
function serve(first: object) {
  const server = { plan: first, reads: 0 }
  stubFetch({ 'GET /api/stacks/plan': () => { server.reads += 1; return res(server.plan) } })
  return server
}
const reads = (server: { reads: number }) => server.reads

test('a plan is live while a job runs or a failed app waits, and not otherwise', () => {
  expect(planLive(null)).toBe(false)
  expect(planLive(emptyPlan)).toBe(false)
  expect(planLive(ENDED)).toBe(false)
  expect(planLive(LIVE)).toBe(true)
  expect(planLive({ rows: [planRow('heimdall', 'failed', 0, 'boom')], job_id: null, stack: 'manage' })).toBe(true)
})

test('an idle page shows nothing and reads once', async () => {
  const server = serve(emptyPlan)
  const { result } = renderHook(() => useStackPlan(10))
  await waitFor(() => expect(result.current.plan).not.toBeNull())
  await new Promise((r) => setTimeout(r, 60))
  expect(result.current.show).toBe(false)
  expect(reads(server)).toBe(1)
})

test('a live plan shows, polls, and stays shown after it ends until it is dismissed', async () => {
  const server = serve(LIVE)
  const { result } = renderHook(() => useStackPlan(10))
  await waitFor(() => expect(result.current.show).toBe(true))
  await waitFor(() => expect(reads(server)).toBeGreaterThan(2))
  server.plan = ENDED
  await waitFor(() => expect(result.current.live).toBe(false))
  expect(result.current.show).toBe(true)
  act(() => result.current.dismiss())
  await waitFor(() => expect(result.current.show).toBe(false))
})

test('a Dismiss clicked while this hook still reads the plan as live is not undone by that read', async () => {
  const server = serve(LIVE)
  const { result } = renderHook(() => useStackPlan(10))
  await waitFor(() => expect(result.current.show).toBe(true))
  act(() => result.current.dismiss()) // the progress view saw the end; this hook has not read it yet
  expect(result.current.show).toBe(false)
  const before = reads(server)
  await waitFor(() => expect(reads(server)).toBeGreaterThan(before + 2)) // it keeps reading "live" for a while
  expect(result.current.show).toBe(false)
  server.plan = ENDED
  await waitFor(() => expect(result.current.live).toBe(false))
  await new Promise((r) => setTimeout(r, 50))
  expect(result.current.show).toBe(false) // and once the plan is seen idle it stays dismissed
})

test('a new plan after a dismissal shows again', async () => {
  const server = serve(LIVE)
  const { result } = renderHook(() => useStackPlan(10))
  await waitFor(() => expect(result.current.show).toBe(true))
  server.plan = ENDED
  await waitFor(() => expect(result.current.live).toBe(false))
  act(() => result.current.dismiss())
  await waitFor(() => expect(result.current.show).toBe(false))
  server.plan = { rows: [planRow('homarr', 'running', 0)], job_id: 4, stack: 'manage' }
  act(() => result.current.reload())
  await waitFor(() => expect(result.current.show).toBe(true))
})

test('follow shows the plan that a start just made, even before the first read is live', async () => {
  const server = serve(emptyPlan)
  const { result } = renderHook(() => useStackPlan(10))
  await waitFor(() => expect(result.current.plan).not.toBeNull())
  expect(result.current.show).toBe(false)
  server.plan = ENDED
  act(() => result.current.follow())
  await waitFor(() => expect(result.current.show).toBe(true))
})
