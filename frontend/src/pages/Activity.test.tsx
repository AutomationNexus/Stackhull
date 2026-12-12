import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Link } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../api/client'
import { res, stubFetch } from '../test/helpers'
import { renderAt, Where } from '../test/render'
import { Activity } from './Activity'

afterEach(() => vi.unstubAllGlobals())

const item = (id: number, action = 'app.install'): Schemas['ActivityItem'] => ({
  id, ts: `2026-10-18T10:00:0${id}Z`, actor: 'operator', action, target: 'sonarr', detail: {},
})
// The default view leaves out the scheduler's own entries; the system's stay.
const EX = 'exclude_actor=scheduler'
const at = (q = '') => renderAt(<><Activity /><Where /></>, `/audit${q}`, '/audit')

test('lists rows, reads filters from the URL and applies new ones to it', async () => {
  const f = stubFetch({
    [`GET /api/activity?action=app.*&${EX}&limit=100`]: res({ items: [item(2, 'app.start')], next_cursor: null }),
    'GET /api/activity?actor=operator&action=app.*&limit=100': res({ items: [item(3, 'app.stop')], next_cursor: null }),
  })
  at('?action=app.*')
  expect(await screen.findByText('app.start')).toBeInTheDocument()
  expect(screen.getByRole('heading', { level: 1, name: 'Audit log' })).toBeInTheDocument()
  expect(screen.getByLabelText('Action')).toHaveValue('app.*')
  await userEvent.type(screen.getByLabelText('Actor'), 'operator')
  await userEvent.click(screen.getByRole('button', { name: 'Apply' }))
  expect(await screen.findByText('app.stop')).toBeInTheDocument()
  expect(screen.queryByText('app.start')).not.toBeInTheDocument()
  expect(f).toHaveBeenCalledWith('/api/activity?actor=operator&action=app.*&limit=100', expect.anything())
  expect(screen.getByTestId('where')).toHaveTextContent('/audit?actor=operator&action=app.*')
})

test('Load more continues with the cursor and ends when there is none', async () => {
  stubFetch({
    [`GET /api/activity?${EX}&limit=100`]: res({ items: [item(2)], next_cursor: 'abc' }),
    [`GET /api/activity?${EX}&limit=100&cursor=abc`]: res({ items: [item(1, 'app.remove')], next_cursor: null }),
  })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Load more' }))
  expect(await screen.findByText('app.remove')).toBeInTheDocument()
  expect(screen.getAllByRole('row')).toHaveLength(3)
  expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument()
})

test('a 422 shows its message at the filter it names', async () => {
  stubFetch({
    [`GET /api/activity?action=Bad%21&${EX}&limit=100`]: res({
      code: 'validation_error', message: 'invalid request',
      detail: { fields: { action: 'use an exact action or a prefix form' } },
    }, 422),
  })
  at('?action=Bad%21')
  expect(await screen.findByText(/use an exact action/)).toBeInTheDocument()
  expect(screen.getByLabelText(/Action/)).toHaveAttribute('aria-invalid', 'true')
  expect(screen.getByLabelText(/Actor/)).toHaveAttribute('aria-invalid', 'false')
})

test('says so when nothing matches', async () => {
  stubFetch({ [`GET /api/activity?${EX}&limit=100`]: res({ items: [], next_cursor: null }) })
  at()
  expect(await screen.findByText(/^No activity matches\./)).toBeInTheDocument()
})

test('a second click on Load more while a page is loading asks for it once', async () => {
  let answer: (r: ReturnType<typeof res>) => void = () => {}
  const page = new Promise<ReturnType<typeof res>>((resolve) => { answer = resolve })
  const f = stubFetch({
    [`GET /api/activity?${EX}&limit=100`]: res({ items: [item(2)], next_cursor: 'abc' }),
    [`GET /api/activity?${EX}&limit=100&cursor=abc`]: (() => page) as unknown as () => ReturnType<typeof res>,
  })
  at()
  const button = await screen.findByRole('button', { name: 'Load more' })
  await userEvent.click(button)
  await userEvent.click(button)
  answer(res({ items: [item(1, 'app.remove')], next_cursor: null }))
  expect(await screen.findByText('app.remove')).toBeInTheDocument()
  expect(f.mock.calls.filter(([u]) => String(u).includes('cursor=abc'))).toHaveLength(1)
  expect(screen.getAllByRole('row')).toHaveLength(3)
})

test('the filters sit in a toolbar and each row is a time, actor, action and target cell', async () => {
  stubFetch({ [`GET /api/activity?${EX}&limit=100`]: res({ items: [item(2)], next_cursor: null }) })
  at()
  expect(screen.getByRole('toolbar', { name: 'Audit log filters' })).toContainElement(screen.getByRole('form', { name: 'Filters' }))
  expect(await screen.findByRole('cell', { name: 'app.install' })).toBeInTheDocument()
  expect(screen.getByRole('cell', { name: '2026-10-18 10:00 UTC' })).toBeInTheDocument()
  expect(screen.getByRole('cell', { name: 'operator' })).toBeInTheDocument()
  expect(screen.getByRole('cell', { name: 'sonarr' })).toBeInTheDocument()
  expect(screen.getByText('1 entry')).toBeInTheDocument()
})

test('before the answer the log shows its loading state, not "No activity matches."', async () => {
  let answer: (r: ReturnType<typeof res>) => void = () => {}
  const page = new Promise<ReturnType<typeof res>>((resolve) => { answer = resolve })
  stubFetch({ [`GET /api/activity?${EX}&limit=100`]: (() => page) as unknown as () => ReturnType<typeof res> })
  at()
  expect(screen.getByRole('region', { name: 'Log' })).toHaveAttribute('aria-busy', 'true')
  expect(screen.queryByText(/^No activity matches\./)).not.toBeInTheDocument()
  answer(res({ items: [], next_cursor: null }))
  expect(await screen.findByText(/^No activity matches\./)).toBeInTheDocument()
  expect(screen.getByRole('region', { name: 'Log' })).not.toHaveAttribute('aria-busy')
})

test('a failure that names no filter shows the server message', async () => {
  stubFetch({ [`GET /api/activity?${EX}&limit=100`]: res({ code: 'internal', message: 'the activity log is unavailable' }, 500) })
  at()
  expect(await screen.findByRole('alert')).toHaveTextContent('the activity log is unavailable')
})

const TOGGLE = 'Show scheduler entries'
// The shell's own polls (system info and attention; both mounted by `renderAt`) are not the page's requests.
const SHELL = new Set(['/api/system/info', '/api/system/attention'])
const asked = (f: ReturnType<typeof stubFetch>) => f.mock.calls.map(([u]) => String(u)).filter((u) => !SHELL.has(u))

test('the default request leaves out the scheduler only; system rows are kept', async () => {
  const f = stubFetch({ [`GET /api/activity?${EX}&limit=100`]: res({ items: [item(2)], next_cursor: null }) })
  at()
  expect(await screen.findByText('app.install')).toBeInTheDocument()
  expect(asked(f)).toEqual([`/api/activity?${EX}&limit=100`])
  expect(asked(f)[0]).not.toContain('system')
  expect(screen.getByRole('checkbox', { name: TOGGLE })).not.toBeChecked()
})

test('the toggle lifts the exclusion, keeps it in the address, and turns it back on', async () => {
  const f = stubFetch({
    [`GET /api/activity?${EX}&limit=100`]: res({ items: [item(2)], next_cursor: null }),
    'GET /api/activity?limit=100': res({ items: [item(3, 'scheduler.tick')], next_cursor: null }),
  })
  at()
  await screen.findByText('app.install')
  await userEvent.click(screen.getByRole('checkbox', { name: TOGGLE }))
  expect(await screen.findByText('scheduler.tick')).toBeInTheDocument()
  expect(screen.getByTestId('where')).toHaveTextContent('/audit?all=1')
  expect(asked(f).at(-1)).toBe('/api/activity?limit=100')
  expect(asked(f).at(-1)).not.toContain('exclude_actor')
  await userEvent.click(screen.getByRole('checkbox', { name: TOGGLE }))
  expect(await screen.findByText('app.install')).toBeInTheDocument()
  expect(screen.getByTestId('where')).toHaveTextContent(/^\/audit$/)
  expect(asked(f).at(-1)).toBe(`/api/activity?${EX}&limit=100`)
})

test('all=1 in the address starts with the toggle on and sends no exclusion', async () => {
  const f = stubFetch({ 'GET /api/activity?limit=100': res({ items: [item(2)], next_cursor: null }) })
  at('?all=1')
  expect(await screen.findByText('app.install')).toBeInTheDocument()
  expect(screen.getByRole('checkbox', { name: TOGGLE })).toBeChecked()
  expect(asked(f)).toEqual(['/api/activity?limit=100'])
})

test('an actor filter overrides the default, so actor=scheduler still works', async () => {
  const f = stubFetch({ 'GET /api/activity?actor=scheduler&limit=100': res({ items: [{ ...item(2, 'scheduler.tick'), actor: 'scheduler' }], next_cursor: null }) })
  at('?actor=scheduler')
  expect(await screen.findByText('scheduler.tick')).toBeInTheDocument()
  expect(asked(f)).toEqual(['/api/activity?actor=scheduler&limit=100'])
  expect(asked(f).join()).not.toContain('exclude_actor')
})

test('Apply keeps all=1, and the exclusion rides along with the other filters and with Load more', async () => {
  const f = stubFetch({
    'GET /api/activity?limit=100': res({ items: [], next_cursor: null }),
    [`GET /api/activity?target=sonarr&${EX}&limit=100`]: res({ items: [item(2)], next_cursor: 'abc' }),
    [`GET /api/activity?target=sonarr&${EX}&limit=100&cursor=abc`]: res({ items: [item(1, 'app.remove')], next_cursor: null }),
    'GET /api/activity?target=sonarr&limit=100': res({ items: [item(5, 'app.all')], next_cursor: null }),
  })
  at('?all=1')
  await userEvent.click(screen.getByRole('checkbox', { name: TOGGLE })) // off again
  await userEvent.type(screen.getByLabelText('Target'), 'sonarr')
  await userEvent.click(screen.getByRole('button', { name: 'Apply' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Load more' }))
  expect(await screen.findByText('app.remove')).toBeInTheDocument()
  expect(asked(f).at(-1)).toBe(`/api/activity?target=sonarr&${EX}&limit=100&cursor=abc`)
  await userEvent.click(screen.getByRole('checkbox', { name: TOGGLE })) // on, with the target kept
  expect(await screen.findByText('app.all')).toBeInTheDocument()
  expect(screen.getByTestId('where')).toHaveTextContent('/audit?target=sonarr&all=1')
  await userEvent.clear(screen.getByLabelText('Target'))
  await userEvent.type(screen.getByLabelText('Target'), 'sonarr')
  await userEvent.click(screen.getByRole('button', { name: 'Apply' }))
  expect(screen.getByTestId('where')).toHaveTextContent('/audit?target=sonarr&all=1') // Apply did not drop all=1
})

const HIDDEN = 'Scheduler entries are hidden.'

test('an empty default view says the scheduler entries are hidden', async () => {
  stubFetch({ [`GET /api/activity?${EX}&limit=100`]: res({ items: [], next_cursor: null }) })
  at()
  expect(await screen.findByText(`No activity matches. ${HIDDEN}`)).toBeInTheDocument()
})

test('the hidden-entries hint is absent with all=1 and with an actor filter', async () => {
  stubFetch({
    'GET /api/activity?limit=100': res({ items: [], next_cursor: null }),
    'GET /api/activity?actor=scheduler&limit=100': res({ items: [], next_cursor: null }),
  })
  const first = at('?all=1')
  expect(await screen.findByText('No activity matches.')).toBeInTheDocument()
  expect(screen.queryByText(new RegExp(HIDDEN))).toBeNull()
  first.unmount()
  at('?actor=scheduler')
  expect(await screen.findByText('No activity matches.')).toBeInTheDocument()
  expect(screen.queryByText(new RegExp(HIDDEN))).toBeNull()
})

// The filter draft was set once, so a link, Back or Forward that changed the address left the inputs showing the old
// filters beside the new results.
test('the filter inputs follow the address, and the scheduler toggle keeps text that was typed but not applied', async () => {
  stubFetch({
    [`GET /api/activity?action=app.*&${EX}&limit=100`]: res({ items: [item(2, 'app.start')], next_cursor: null }),
    'GET /api/activity?actor=amy&action=app.stop&limit=100': res({ items: [item(3, 'app.stop')], next_cursor: null }),
    [`GET /api/activity?${EX}&limit=100`]: res({ items: [item(4, 'app.remove')], next_cursor: null }),
    'GET /api/activity?limit=100': res({ items: [item(5, 'app.update')], next_cursor: null }),
  })
  renderAt(
    <><Activity /><Where /><Link to="/audit?actor=amy&action=app.stop">By Amy</Link><Link to="/audit">Everything</Link></>,
    '/audit?action=app.*', '/audit',
  )
  expect(await screen.findByText('app.start')).toBeInTheDocument()
  expect(screen.getByLabelText('Action')).toHaveValue('app.*')

  await userEvent.click(screen.getByRole('link', { name: 'By Amy' }))
  expect(await screen.findByText('app.stop')).toBeInTheDocument()
  expect(screen.getByLabelText('Actor')).toHaveValue('amy')
  expect(screen.getByLabelText('Action')).toHaveValue('app.stop')

  await userEvent.click(screen.getByRole('link', { name: 'Everything' }))
  expect(await screen.findByText('app.remove')).toBeInTheDocument()
  expect(screen.getByLabelText('Actor')).toHaveValue('')
  expect(screen.getByLabelText('Action')).toHaveValue('')

  // Not part of the address yet: lifting the scheduler exclusion must not throw it away.
  await userEvent.type(screen.getByLabelText('Target'), 'sonarr')
  await userEvent.click(screen.getByRole('checkbox', { name: 'Show scheduler entries' }))
  expect(await screen.findByText('app.update')).toBeInTheDocument()
  expect(screen.getByTestId('where')).toHaveTextContent('/audit?all=1')
  expect(screen.getByLabelText('Target')).toHaveValue('sonarr')
})
