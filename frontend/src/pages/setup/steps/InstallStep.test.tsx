import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { FakeEventSource, res, sent, stubEventSource, stubFetch } from '../../../test/helpers'
import { emitOn, stepProps } from '../../../test/stepProps'
import { InstallStep } from './InstallStep'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => {
  cleanup() // unmount first: a pending passive effect needs EventSource
  vi.unstubAllGlobals()
})

const status = (s: string) => ({ type: 'status', status: s })
const row = (position: number, app: string, state: string, jobId: number | null = null) => ({
  position, app, status: state, job_id: jobId, error: null,
})
const plan = (rows: unknown[], jobId: number | null) => ({ rows, job_id: jobId })

test('with no plan it starts the server-side order and then follows it', async () => {
  let reads = 0
  const f = stubFetch({
    'GET /api/system/setup/install': () =>
      res(reads++ === 0 ? plan([], null) : plan([row(0, 'db', 'running', 10), row(1, 'radarr', 'pending')], 10)),
    'POST /api/system/setup/install/start': () => res({ job_id: 10 }, 202),
  })
  const p = stepProps()
  p.shared.order = ['db', 'radarr']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('region', { name: 'Job 10' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing db (1 of 2)' })).toBeInTheDocument()
  const init = sent(f, 'POST /api/system/setup/install/start')
  expect(JSON.parse(init?.body as string)).toEqual({ apps: ['db', 'radarr'] })
  expect(init?.headers['X-CSRF-Token']).toBe('tok')
})

test('a succeeded job re-reads the plan, which names the next app; the manager runs it', async () => {
  const plans = [
    plan([row(0, 'db', 'running', 10), row(1, 'radarr', 'pending')], 10),
    plan([row(0, 'db', 'succeeded', 10), row(1, 'radarr', 'running', 11)], 11),
    plan([row(0, 'db', 'succeeded', 10), row(1, 'radarr', 'succeeded', 11)], null),
  ]
  let reads = 0
  const f = stubFetch({ 'GET /api/system/setup/install': () => res(plans[Math.min(reads++, plans.length - 1)]) })
  const es = FakeEventSource
  const p = stepProps()
  render(<InstallStep {...p} />)
  await screen.findByRole('region', { name: 'Job 10' })
  await emitOn(es, 0, status('succeeded'))
  expect(await screen.findByRole('region', { name: 'Job 11' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing radarr (2 of 2)' })).toBeInTheDocument()
  await emitOn(es, 1, status('succeeded'))
  expect(await screen.findByText('All selected apps are installed.')).toHaveAttribute('role', 'status')
  expect(sent(f, 'POST /api/system/setup/install/start')).toBeUndefined()
})

test('a remount re-attaches to the live plan instead of starting it again', async () => {
  const f = stubFetch({
    'GET /api/system/setup/install': res(
      plan([row(0, 'db', 'succeeded', 10), row(1, 'radarr', 'running', 11)], 11),
    ),
  })
  const p = stepProps()
  p.shared.order = ['db', 'radarr']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('region', { name: 'Job 11' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing radarr (2 of 2)' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/system/setup/install/start')).toBeUndefined()
})

test('a second tab that loses the start race follows the plan instead of reporting a conflict', async () => {
  const plans = [
    plan([], null),
    plan([row(0, 'db', 'running', 40), row(1, 'radarr', 'pending')], 40),
  ]
  let reads = 0
  stubFetch({
    'GET /api/system/setup/install': () => res(plans[Math.min(reads++, plans.length - 1)]),
    'POST /api/system/setup/install/start': () => res({ code: 'conflict', message: 'a plan is already running' }, 409),
  })
  const p = stepProps()
  p.shared.order = ['db', 'radarr']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('region', { name: 'Job 40' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing db (1 of 2)' })).toBeInTheDocument()
  expect(screen.queryByRole('alert')).toBeNull()
})

test('a refused start (a missing kernel module) shows the server message and no progress view', async () => {
  const message = 'kernel modules are not loaded (wg-easy: wireguard): load them with `modprobe wireguard` and add them to `/etc/modules-load.d/`'
  stubFetch({
    'GET /api/system/setup/install': () => res(plan([], null)),
    'POST /api/system/setup/install/start': () => res({ code: 'validation_error', message }, 422),
  })
  const p = stepProps()
  p.shared.order = ['wg-easy']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('alert')).toHaveTextContent(message)
  expect(screen.queryByRole('list', { name: 'Install plan' })).toBeNull()
})

// WP-87: a refused start stays retryable from the same page; each start answers from a list, last one repeating
function refusedThen(answers: Array<[unknown, number]>, after: unknown[] = []) {
  let starts = 0
  let reads = 0
  const f = stubFetch({
    'GET /api/system/setup/install': () => res(starts > 1 && after.length ? after[Math.min(reads++, after.length - 1)] : plan([], null)),
    'POST /api/system/setup/install/start': () => {
      const [body, code] = answers[Math.min(starts++, answers.length - 1)]
      return res(body, code)
    },
  })
  const posted = () => f.mock.calls.filter((c) => c[0] === '/api/system/setup/install/start').map((c) => JSON.parse(c[1]?.body as string))
  return { f, starts: posted }
}
const refusal = (message: string) => [{ code: 'validation_error', message }, 422] as [unknown, number]

test('a refused start offers Try again next to Go to dashboard', async () => {
  refusedThen([refusal('load wireguard')])
  const p = stepProps()
  p.shared.order = ['wg-easy']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('alert')).toHaveTextContent('load wireguard')
  expect(screen.getByRole('button', { name: 'Try again' })).toBeEnabled()
  await userEvent.click(screen.getByRole('button', { name: 'Go to dashboard' }))
  expect(p.onDone).toHaveBeenCalled()
})

test('Try again re-posts the same apps and, once the start succeeds, shows the plan', async () => {
  const { starts } = refusedThen([refusal('load wireguard'), [{ job_id: 10 }, 202]], [
    plan([row(0, 'db', 'running', 10), row(1, 'wg-easy', 'pending')], 10),
  ])
  const p = stepProps()
  p.shared.order = ['db', 'wg-easy']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('alert')).toHaveTextContent('load wireguard')
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByRole('list', { name: 'Install plan' })).toBeInTheDocument()
  expect(screen.getByRole('region', { name: 'Job 10' })).toBeInTheDocument()
  expect(screen.queryByRole('alert')).toBeNull()
  expect(starts()).toEqual([{ apps: ['db', 'wg-easy'] }, { apps: ['db', 'wg-easy'] }])
})

test('a second refusal on Try again shows the new message', async () => {
  const { starts } = refusedThen([refusal('load wireguard'), refusal('port 51820 is taken')])
  const p = stepProps()
  p.shared.order = ['wg-easy']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('alert')).toHaveTextContent('load wireguard')
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('port 51820 is taken'))
  expect(screen.getByRole('button', { name: 'Try again' })).toBeEnabled()
  expect(starts()).toHaveLength(2)
})

test('a conflict on Try again follows the plan another tab started', async () => {
  refusedThen([refusal('load wireguard'), [{ code: 'conflict', message: 'a plan is already running' }, 409]], [
    plan([row(0, 'db', 'running', 40), row(1, 'wg-easy', 'pending')], 40),
  ])
  const p = stepProps()
  p.shared.order = ['db', 'wg-easy']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('alert')).toHaveTextContent('load wireguard')
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByRole('region', { name: 'Job 40' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing db (1 of 2)' })).toBeInTheDocument()
  expect(screen.queryByRole('alert')).toBeNull()
})

test('a failed app offers Retry and Skip, and Retry calls the route', async () => {
  const plans = [
    plan([row(0, 'db', 'failed', 21), row(1, 'radarr', 'pending')], 21),
    plan([row(0, 'db', 'running', 22), row(1, 'radarr', 'pending')], 22),
  ]
  let reads = 0
  const f = stubFetch({
    'GET /api/system/setup/install': () => res(plans[Math.min(reads++, plans.length - 1)]),
    'POST /api/system/setup/install/retry': () => res({ job_id: 22 }, 202),
  })
  render(<InstallStep {...stepProps()} />)
  expect(await screen.findByText('Installing db failed.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByRole('region', { name: 'Job 22' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/system/setup/install/retry')).toBeDefined()
})

test('Skip calls the route and the plan continues with the next app', async () => {
  const plans = [
    plan([row(0, 'db', 'failed', 21), row(1, 'radarr', 'pending')], 21),
    plan([row(0, 'db', 'skipped', 21), row(1, 'radarr', 'running', 31)], 31),
  ]
  let reads = 0
  const f = stubFetch({
    'GET /api/system/setup/install': () => res(plans[Math.min(reads++, plans.length - 1)]),
    'POST /api/system/setup/install/skip': () => res({ job_id: 31 }, 202),
  })
  render(<InstallStep {...stepProps()} />)
  await screen.findByText('Installing db failed.')
  await userEvent.click(screen.getByRole('button', { name: 'Skip' }))
  expect(await screen.findByRole('region', { name: 'Job 31' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Installing radarr (2 of 2)' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/system/setup/install/skip')).toBeDefined()
})

test('skipped apps are listed on the final screen instead of claiming success', async () => {
  stubFetch({
    'GET /api/system/setup/install': res(
      plan([row(0, 'db', 'skipped', 50), row(1, 'radarr', 'succeeded', 51), row(2, 'sonarr', 'skipped', 52)], null),
    ),
  })
  render(<InstallStep {...stepProps()} />)
  expect(await screen.findByRole('status')).toHaveTextContent('Installed 1 of 3 apps.')
  expect(screen.getByRole('alert')).toHaveTextContent('Skipped: db, sonarr. They may be partly installed')
})

test('with nothing selected it starts nothing, says the setup is complete, and goes on', async () => {
  const f = stubFetch({ 'GET /api/system/setup/install': res(plan([], null)) })
  const p = stepProps()
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('status')).toHaveTextContent('Setup is complete.')
  await userEvent.click(screen.getByRole('button', { name: 'Go to dashboard' }))
  expect(p.onDone).toHaveBeenCalled()
  expect(sent(f, 'POST /api/system/setup/install/start')).toBeUndefined()
})

test('the plan shows as a progress list: each app in order with its status', async () => {
  stubFetch({
    'GET /api/system/setup/install': res(
      plan([row(0, 'db', 'succeeded', 60), row(1, 'radarr', 'running', 61), row(2, 'sonarr', 'pending')], 61),
    ),
  })
  render(<InstallStep {...stepProps()} />)
  const list = await screen.findByRole('list', { name: 'Install plan' })
  const items = within(list).getAllByRole('listitem')
  expect(items.map((li) => li.textContent)).toEqual(['dbsucceeded', 'radarrrunning', 'sonarrpending'])
  expect(items.map((li) => li.getAttribute('data-status'))).toEqual(['succeeded', 'running', 'pending'])
  expect(screen.getByRole('heading', { name: 'Installing radarr (2 of 3)' })).toBeInTheDocument()
})

// -- WP-261c: the start carries the acknowledgement the Apps step collected ------------------------------------

test('the start carries the apps whose LAN warning the Apps step showed, and no acknowledge when there are none', async () => {
  let reads = 0
  const f = stubFetch({
    'GET /api/system/setup/install': () => res(reads++ === 0 ? plan([], null) : plan([row(0, 'heimdall', 'running', 10), row(1, 'homarr', 'pending')], 10)),
    'POST /api/system/setup/install/start': () => res({ job_id: 10 }, 202),
  })
  const p = stepProps()
  p.shared.order = ['heimdall', 'homarr']
  p.shared.acknowledge = ['heimdall']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('region', { name: 'Job 10' })).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/system/setup/install/start')?.body as string)).toEqual({
    apps: ['heimdall', 'homarr'], acknowledge: ['heimdall'],
  })
})

test('a start the server refuses for a missing acknowledgement shows its message and Try again sends the same acknowledgement', async () => {
  const message = 'Acknowledge the risk first. Stash has no login of its own, and a LAN port skips the Stackhull sign-in.'
  const { starts } = refusedThen([refusal(message)])
  const p = stepProps()
  p.shared.order = ['stash']
  render(<InstallStep {...p} />)
  expect(await screen.findByRole('alert')).toHaveTextContent(message)
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  await waitFor(() => expect(starts()).toHaveLength(2))
  expect(starts()).toEqual([{ apps: ['stash'] }, { apps: ['stash'] }]) // never acknowledged silently
})
