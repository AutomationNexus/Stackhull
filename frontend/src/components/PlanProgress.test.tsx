/* The extracted install-plan view. The wizard's own cases live in InstallStep.test.tsx; these cover what the
   extraction added: the URLs are props (the stack plan), names, the optional end button and the job-end callback. */
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { FakeEventSource, res, sent, stubEventSource, stubFetch } from '../test/helpers'
import { emitOn } from '../test/stepProps'
import { planRow } from '../test/stacks'
import { PlanProgress } from './PlanProgress'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => {
  cleanup() // unmount first: a pending passive effect needs EventSource
  vi.unstubAllGlobals()
})

const plan = (rows: unknown[], jobId: number | null, stack: string | null = 'manage') => ({ rows, job_id: jobId, stack })
const STACK = { planUrl: '/api/stacks/plan', actionUrl: '/api/stacks/plan' }

test('it follows the plan at the URL it is given and names each row by the names it is given', async () => {
  const f = stubFetch({
    'GET /api/stacks/plan': res(plan([planRow('heimdall', 'running', 0), planRow('db', 'pending', 1)], 70)),
  })
  render(<PlanProgress {...STACK} names={{ heimdall: 'Heimdall' }} />)
  expect(await screen.findByRole('region', { name: 'Job 70' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing Heimdall (1 of 2)' })).toBeInTheDocument()
  const items = within(screen.getByRole('list', { name: 'Install plan' })).getAllByRole('listitem')
  expect(items.map((li) => li.textContent)).toEqual(['Heimdallrunning', 'dbpending']) // an app a ticked one needs shows its id
  expect(f.mock.calls.every((c) => c[0] === '/api/stacks/plan')).toBe(true)
})

test('a plan with no rows and no start sends nothing and says the empty text', async () => {
  const f = stubFetch({ 'GET /api/stacks/plan': res(plan([], null, null)) })
  render(<PlanProgress {...STACK} empty="Nothing is being installed." />)
  expect(await screen.findByRole('status')).toHaveTextContent('Nothing is being installed.')
  expect(f.mock.calls.filter((c) => c[1]?.method === 'POST')).toHaveLength(0)
})

test('the end button is only there when the page gives one, and carries its label', async () => {
  stubFetch({ 'GET /api/stacks/plan': res(plan([planRow('heimdall', 'succeeded', 0)], null)) })
  const done = vi.fn()
  const first = render(<PlanProgress {...STACK} />)
  expect(await screen.findByText('All selected apps are installed.')).toHaveAttribute('role', 'status')
  expect(screen.queryByRole('button')).toBeNull()
  first.unmount()
  render(<PlanProgress {...STACK} onDone={done} doneLabel="Dismiss" />)
  await userEvent.click(await screen.findByRole('button', { name: 'Dismiss' }))
  expect(done).toHaveBeenCalledOnce()
})

test('a failed app offers Retry and Skip on the stack plan routes', async () => {
  const plans = [
    plan([planRow('heimdall', 'failed', 0, 'image pull failed'), planRow('db', 'pending', 1)], 80),
    plan([planRow('heimdall', 'skipped', 0), planRow('db', 'running', 1)], 81),
  ]
  let reads = 0
  const f = stubFetch({
    'GET /api/stacks/plan': () => res(plans[Math.min(reads++, plans.length - 1)]),
    'POST /api/stacks/plan/skip': () => res({ job_id: 81 }, 202),
  })
  render(<PlanProgress {...STACK} names={{ heimdall: 'Heimdall' }} />)
  expect(await screen.findByText('Installing Heimdall failed.')).toBeInTheDocument()
  expect(screen.getByText('image pull failed')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Skip' }))
  expect(await screen.findByRole('region', { name: 'Job 81' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/stacks/plan/skip')).toBeDefined()
  expect(sent(f, 'POST /api/system/setup/install/skip')).toBeUndefined()
})

test('the job of one app ending re-reads the plan and tells the page (onJobEnd)', async () => {
  const plans = [
    plan([planRow('heimdall', 'running', 0)], 90),
    plan([planRow('heimdall', 'succeeded', 0)], null),
  ]
  let reads = 0
  stubFetch({ 'GET /api/stacks/plan': () => res(plans[Math.min(reads++, plans.length - 1)]) })
  const ended = vi.fn()
  render(<PlanProgress {...STACK} onJobEnd={ended} />)
  await screen.findByRole('region', { name: 'Job 90' })
  await emitOn(FakeEventSource, 0, { type: 'status', status: 'succeeded' })
  expect(await screen.findByText('All selected apps are installed.')).toBeInTheDocument()
  expect(ended).toHaveBeenCalledOnce()
})

test('skipped apps are named by their names on the final screen', async () => {
  stubFetch({
    'GET /api/stacks/plan': res(plan([planRow('heimdall', 'skipped', 0), planRow('db', 'succeeded', 1)], null)),
  })
  render(<PlanProgress {...STACK} names={{ heimdall: 'Heimdall' }} />)
  expect(await screen.findByRole('status')).toHaveTextContent('Installed 1 of 2 apps.')
  expect(screen.getByRole('alert')).toHaveTextContent('Skipped: Heimdall.')
})
