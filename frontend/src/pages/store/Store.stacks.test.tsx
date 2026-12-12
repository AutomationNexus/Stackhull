/* The store's stack features: panels titled and ordered by /api/stacks, the stack filter, Install stack,
   the ?stack= param and the plan banner. The card, filter and switch-group behaviour stays in Store.test.tsx. */
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { renderAt, Where } from '../../test/render'
import { emptyPlan, member, planRow, stack } from '../../test/stacks'
import { Store } from './Store'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => {
  cleanup() // unmount first: a pending passive effect (the job's stream) needs EventSource
  vi.unstubAllGlobals()
})

const app = (id: string, group: string) => ({ id, name: id, group, installed: false, state: 'absent', has_icon: false, capabilities: [], install_note: null })
const STACK_LIST = res({ stacks: [
  stack('media', 'Media servers', 2, [member('radarr', { core: true }), member('sonarr')]),
  stack('manage', 'Management', 9, [member('heimdall', { core: true }), member('homarr')]),
] })
// the apps list names heimdall first, so an order that follows /api/stacks cannot be an accident
const APPS = res({ apps: [app('heimdall', 'manage'), app('homarr', 'manage'), app('radarr', 'media'), app('sonarr', 'media')] })

type Routes = Parameters<typeof stubFetch>[0]
const withStacks = (extra: Routes = {}) => stubFetch({
  'GET /api/apps?installed=false': APPS, 'GET /api/custom-apps': res([]), 'GET /api/stacks': STACK_LIST,
  'GET /api/stacks/plan': res(emptyPlan), ...extra,
})

test('the panels carry the stack titles and blurbs in the order /api/stacks gives, not the app order', async () => {
  withStacks()
  renderAt(<Store />, '/store')
  await screen.findByRole('region', { name: 'Management' })
  const titles = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)
  expect(titles.filter((t) => t === 'Media servers' || t === 'Management')).toEqual(['Media servers', 'Management'])
  expect(within(screen.getByRole('region', { name: 'Management' })).getByText('Management blurb.')).toBeInTheDocument()
  const picker = screen.getByRole('combobox', { name: 'Filter by stack' })
  expect([...picker.querySelectorAll('option')].map((o) => o.textContent)).toEqual(['All stacks', 'Media servers', 'Management', 'Custom'])
})

test('the stack filter narrows the panels by stack title', async () => {
  withStacks()
  renderAt(<Store />, '/store')
  await screen.findByRole('region', { name: 'Management' })
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Filter by stack' }), 'Management')
  expect(screen.getByRole('region', { name: 'Management' })).toBeInTheDocument()
  expect(screen.queryByRole('region', { name: 'Media servers' })).toBeNull()
  expect(screen.getByText('2 of 4 apps')).toBeInTheDocument()
})

test('a failed /api/stacks falls back to the group id and offers no Install stack', async () => {
  stubFetch({ 'GET /api/apps?installed=false': APPS, 'GET /api/custom-apps': res([]) })
  renderAt(<Store />, '/store')
  expect(await screen.findByRole('region', { name: 'manage' })).toBeInTheDocument()
  expect(screen.getByRole('region', { name: 'media' })).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /Install stack/ })).toBeNull()
  expect(screen.getByRole('combobox', { name: 'Filter by stack' })).toHaveDisplayValue('All stacks')
  expect(screen.getByRole('button', { name: 'Install heimdall' })).toBeInTheDocument()
})

test('Install stack opens the stack checklist; it is hidden when every member is installed', async () => {
  const running = { installed: true, state: 'running' }
  withStacks({ 'GET /api/stacks': res({ stacks: [
    stack('media', 'Media servers', 2, [member('radarr', running), member('sonarr', running)]),
    stack('manage', 'Management', 9, [member('heimdall', { core: true }), member('homarr')]),
  ] }) })
  renderAt(<Store />, '/store')
  const manage = await screen.findByRole('region', { name: 'Management' })
  expect(within(screen.getByRole('region', { name: 'Media servers' })).queryByRole('button', { name: /Install stack/ })).toBeNull()
  await userEvent.click(within(manage).getByRole('button', { name: 'Install stack… Management' }))
  const dialog = await screen.findByRole('dialog', { name: 'Install Management' })
  expect(within(dialog).getByRole('checkbox', { name: 'heimdall' })).toBeChecked()
  expect(within(dialog).getByRole('checkbox', { name: 'homarr' })).not.toBeChecked()
})

test('?stack= opens that stack once and clears the param', async () => {
  withStacks()
  renderAt(<><Store /><Where /></>, '/store?stack=manage')
  expect(await screen.findByRole('dialog', { name: 'Install Management' })).toBeInTheDocument()
  await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(/^\/store$/))
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(screen.queryByRole('dialog', { name: 'Install Management' })).toBeNull() // not opened a second time
})

test('?stack= for a stack that is not listed opens nothing and is still cleared', async () => {
  withStacks()
  renderAt(<><Store /><Where /></>, '/store?stack=nope')
  await screen.findByRole('region', { name: 'Management' })
  expect(screen.queryByRole('dialog')).toBeNull()
  await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(/^\/store$/))
})

test('a started stack install closes the dialog and the plan banner follows it', async () => {
  let started = false
  const live = { rows: [planRow('heimdall', 'running', 0)], job_id: 12, stack: 'manage' }
  const f = withStacks({
    'GET /api/stacks/plan': () => res(started ? live : emptyPlan),
    'POST /api/stacks/manage/install': () => { started = true; return res({ job_id: 12 }, 202) },
  })
  renderAt(<Store />, '/store')
  await userEvent.click(await screen.findByRole('button', { name: 'Install stack… Management' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Install 1 app' }))
  expect(JSON.parse(sent(f, 'POST /api/stacks/manage/install')?.body as string)).toEqual({ apps: ['heimdall'] })
  expect(await screen.findByRole('heading', { name: 'Installing heimdall (1 of 1)' })).toBeInTheDocument()
  expect(screen.queryByRole('dialog', { name: 'Install Management' })).toBeNull()
  expect(screen.getByRole('region', { name: 'Management install' })).toBeInTheDocument()
})

test('a stack plan that is already live shows its banner on arrival', async () => {
  withStacks({ 'GET /api/stacks/plan': res({ rows: [planRow('radarr', 'running', 0), planRow('sonarr', 'pending', 1)], job_id: 4, stack: 'media' }) })
  renderAt(<Store />, '/store')
  expect(await screen.findByRole('heading', { name: 'Installing radarr (1 of 2)' })).toBeInTheDocument()
  expect(screen.getByRole('region', { name: 'Media servers install' })).toBeInTheDocument()
})

test('with no live plan the store has no install banner', async () => {
  withStacks()
  renderAt(<Store />, '/store')
  await screen.findByRole('region', { name: 'Management' })
  expect(screen.queryByRole('region', { name: /install$/ })).toBeNull()
})
