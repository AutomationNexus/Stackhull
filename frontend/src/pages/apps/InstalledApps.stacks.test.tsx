/* The installed page by stack: sections in stack order, the roll-up line, Add apps and Remove. The list,
   filter, link and switch-banner behaviour stays in InstalledApps.test.tsx. */
import { cleanup, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { emptyPlan, member, planRow, stack } from '../../test/stacks'
import { InstalledApps } from './InstalledApps'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => {
  cleanup() // unmount first: a pending passive effect (the job's stream) needs EventSource
  vi.unstubAllGlobals()
})

const app = (id: string, name: string, group: string, state = 'running') => ({
  id, name, group, installed: true, state, has_icon: false, source: 'bundled', update_available: false,
})
const APPS = res({ apps: [
  app('heimdall', 'Heimdall', 'manage'), app('traefik', 'Traefik', 'builtin'), app('radarr', 'Radarr', 'arr'),
  app('plex', 'Plex', 'media', 'stopped'), app('mine', 'Mine', 'custom'),
] })
const running = { installed: true, state: 'running' }
const STACKS = res({ stacks: [
  stack('arr', 'Arr automation', 1, [member('radarr', { ...running, core: true }), member('sonarr')], {
    rollup: { installed: 1, total: 2, running: 1, attention: 0, links_ok: 4, links_warn: 1, links_fail: 0 },
  }),
  stack('media', 'Media servers', 2, [member('plex', { installed: true, state: 'stopped', core: true })]),
  stack('manage', 'Management', 9, [member('heimdall', { ...running, core: true }), member('homarr')]),
] })

type Routes = Parameters<typeof stubFetch>[0]
const serve = (extra: Routes = {}) => stubFetch({
  'GET /api/apps?installed=true': APPS, 'GET /api/stacks': STACKS, 'GET /api/stacks/plan': res(emptyPlan),
  'GET /api/switches': res({ switches: [] }), ...extra,
})

test('one section per stack in stack order, built-in and custom apps last under Other', async () => {
  serve()
  renderAt(<InstalledApps />, '/apps')
  await screen.findByRole('region', { name: 'Management' })
  const titles = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)
  expect(titles).toEqual(['Arr automation', 'Media servers', 'Management', 'Other'])
  const other = screen.getByRole('region', { name: 'Other' })
  expect(within(other).getByRole('link', { name: 'Traefik details' })).toBeInTheDocument()
  expect(within(other).getByRole('link', { name: 'Mine details' })).toBeInTheDocument()
  expect(within(screen.getByRole('region', { name: 'Arr automation' })).getByRole('link', { name: 'Radarr details' })).toBeInTheDocument()
})

test('a section header shows the roll-up from /api/stacks', async () => {
  serve()
  renderAt(<InstalledApps />, '/apps')
  const arr = await screen.findByRole('region', { name: 'Arr automation' })
  expect(arr.querySelector('.stack-rollup')).toHaveTextContent('1 of 2 installed · 1 running · 0 needs attention · links 4 ok / 1 warn / 0 fail')
  const media = screen.getByRole('region', { name: 'Media servers' })
  expect(media.querySelector('.stack-rollup')).toHaveTextContent('1 of 1 installed · 0 running · 1 needs attention')
})

test('Add apps opens that stack and is hidden when the stack is complete', async () => {
  serve()
  renderAt(<InstalledApps />, '/apps')
  const media = await screen.findByRole('region', { name: 'Media servers' })
  expect(within(media).queryByRole('button', { name: /Add apps/ })).toBeNull() // plex is its only member
  await userEvent.click(within(screen.getByRole('region', { name: 'Arr automation' })).getByRole('button', { name: 'Add apps… Arr automation' }))
  const dialog = await screen.findByRole('dialog', { name: 'Install Arr automation' })
  expect(within(dialog).getByRole('checkbox', { name: /radarr/ })).toBeDisabled() // installed members are locked
  expect(within(dialog).getByRole('checkbox', { name: 'sonarr' })).not.toBeChecked()
})

test('Remove opens the remove summary of that app and confirm queues the remove', async () => {
  const f = serve({
    'POST /api/apps/radarr/remove/preview': res({
      app: 'radarr', lines: ['Stops and removes the containers'], required_by: [], links: [], releases: {}, keeps: 'config and data stay',
    }),
    'POST /api/apps/radarr/remove': res({ job_id: 5 }, 202),
  })
  renderAt(<InstalledApps />, '/apps')
  const arr = await screen.findByRole('region', { name: 'Arr automation' })
  await userEvent.click(within(arr).getByRole('button', { name: 'Remove… Radarr' }))
  const dialog = await screen.findByRole('dialog', { name: 'Remove summary' })
  expect(within(dialog).getByRole('heading', { name: 'Remove Radarr' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/radarr/remove')).toBeUndefined() // not before the confirm
  await userEvent.click(within(dialog).getByRole('button', { name: 'Confirm remove' }))
  expect(await screen.findByRole('region', { name: 'Job 5' })).toBeInTheDocument()
})

test('a built-in app has no Remove (the API refuses it)', async () => {
  serve()
  renderAt(<InstalledApps />, '/apps')
  const other = await screen.findByRole('region', { name: 'Other' })
  expect(within(other).queryByRole('button', { name: 'Remove… Traefik' })).toBeNull()
  expect(within(other).getByRole('button', { name: 'Remove… Mine' })).toBeInTheDocument()
})

test('a refused remove preview shows the reason', async () => {
  serve({ 'POST /api/apps/radarr/remove/preview': res({ code: 'conflict', message: 'a job is running' }, 409) })
  renderAt(<InstalledApps />, '/apps')
  await userEvent.click(await screen.findByRole('button', { name: 'Remove… Radarr' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('a job is running')
})

test('the name filter works across the sections and drops the sections it empties', async () => {
  serve()
  renderAt(<InstalledApps />, '/apps')
  await screen.findByRole('region', { name: 'Management' })
  await userEvent.type(screen.getByRole('searchbox', { name: 'Filter installed apps' }), 'plex')
  expect(screen.getByRole('region', { name: 'Media servers' })).toBeInTheDocument()
  expect(screen.queryByRole('region', { name: 'Management' })).toBeNull()
  expect(screen.queryByRole('region', { name: 'Other' })).toBeNull()
})

test('without /api/stacks the sections are titled by the group id and carry no roll-up or Add apps', async () => {
  stubFetch({ 'GET /api/apps?installed=true': APPS, 'GET /api/switches': res({ switches: [] }) })
  renderAt(<InstalledApps />, '/apps')
  const arr = await screen.findByRole('region', { name: 'arr' })
  expect(arr.querySelector('.stack-rollup')).toBeNull()
  expect(screen.queryByRole('button', { name: /Add apps/ })).toBeNull()
  expect(screen.getByRole('region', { name: 'Other' })).toBeInTheDocument()
})

test('a live stack plan shows its banner above the sections', async () => {
  serve({ 'GET /api/stacks/plan': res({ rows: [planRow('sonarr', 'running', 0)], job_id: 8, stack: 'arr' }) })
  renderAt(<InstalledApps />, '/apps')
  expect(await screen.findByRole('heading', { name: 'Installing sonarr (1 of 1)' })).toBeInTheDocument()
  expect(screen.getByRole('region', { name: 'Arr automation install' })).toBeInTheDocument()
})
