import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../test/helpers'
import { member, stack } from '../test/stacks'
import { CommandPalette } from './CommandPalette'

afterEach(() => vi.unstubAllGlobals())

const app = (id: string, installed: boolean) => ({
  id, name: id, group: 'media', installed, state: installed ? 'running' : 'absent', has_icon: false,
})

function Where() {
  const loc = useLocation()
  return <p data-testid="where">{loc.pathname + loc.search}</p>
}

/** The palette keeps its open state in the shell, so the harness mirrors AppShell. */
function Harness() {
  const [open, setOpen] = useState(false)
  return (
    <>
      <CommandPalette open={open} onOpen={() => setOpen(true)} onClose={() => setOpen(false)} />
      <Where />
      <Routes>
        <Route path="/" element={<p>dashboard page</p>} />
        <Route path="/apps" element={<p>installed page</p>} />
        <Route path="/store" element={<p>store page</p>} />
        <Route path="/system/doctor" element={<p>doctor page</p>} />
      </Routes>
    </>
  )
}

const mount = () => render(<MemoryRouter initialEntries={['/']}><Harness /></MemoryRouter>)
const open = () => userEvent.keyboard('{Meta>}k{/Meta}')
const dialog = () => screen.queryByRole('dialog', { name: 'Command palette' })
const combobox = () => screen.getByRole('combobox', { name: 'Search pages and apps' })

test('meta+k opens the palette and ctrl+k closes it again', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  expect(dialog()).toBeNull()
  await open()
  expect(dialog()).toBeInTheDocument()
  await userEvent.keyboard('{Control>}k{/Control}')
  expect(dialog()).toBeNull()
})

test('typing filters the destinations and reports how many matched', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  expect(screen.getByText('26 results')).toBeInTheDocument() // every sidebar destination, no apps installed

  await userEvent.type(combobox(), 'doctor')
  expect(screen.getByRole('option', { name: /Doctor/ })).toHaveTextContent('/system/doctor')
  expect(screen.queryByRole('option', { name: /Dashboard/ })).toBeNull()
  expect(screen.getByText('1 result')).toBeInTheDocument()

  await userEvent.clear(combobox())
  await userEvent.type(combobox(), 'SYSTEM/DOCTOR') // a path match, case-insensitive
  expect(screen.getByRole('option', { name: /Doctor/ })).toBeInTheDocument()
})

test('the palette lists Logs straight after Jobs and opens /logs', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  const names = screen.getAllByRole('option').map((o) => o.querySelector('.palette-name')?.textContent)
  expect(names.indexOf('Logs')).toBe(names.indexOf('Jobs') + 1)
  expect(screen.getByRole('option', { name: /^Logs/ })).toHaveTextContent('/logs')
})

test('the palette offers the regrouped labels and no old page name', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  expect(screen.getByRole('option', { name: /App links/ })).toHaveTextContent('/links')
  expect(screen.getByRole('option', { name: /Audit log/ })).toHaveTextContent('/audit')
  expect(screen.queryByRole('option', { name: /^Connections/ })).toBeNull()
  expect(screen.queryByRole('option', { name: /^Activity\b/ })).toBeNull()

  await userEvent.type(combobox(), 'v1 import')
  expect(screen.getByRole('option', { name: /v1 import/ })).toHaveTextContent('/system/v1-import')
  await userEvent.clear(combobox())
  await userEvent.type(combobox(), 'migration')
  expect(screen.getByText('No destination matches “migration”.')).toBeInTheDocument()
})

test('the list is capped and says how many results it hides', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  expect(screen.getAllByRole('option')).toHaveLength(12)
  expect(screen.getByText('Showing 12 of 26 results. Type to narrow.')).toBeInTheDocument()
})

test('ArrowDown moves the highlight and Enter navigates, then the palette closes', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  const options = screen.getAllByRole('option')
  expect(options[0]).toHaveAttribute('aria-selected', 'true')

  await userEvent.keyboard('{ArrowDown}')
  expect(options[1]).toHaveAttribute('aria-selected', 'true')
  expect(combobox()).toHaveAttribute('aria-activedescendant', options[1].id)

  await userEvent.keyboard('{Enter}')
  expect(screen.getByTestId('where')).toHaveTextContent('/attention') // the second destination, after Dashboard
  expect(dialog()).toBeNull()
})

test('Escape closes the palette', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  await userEvent.keyboard('{Escape}')
  expect(dialog()).toBeNull()
})

test('a backdrop click closes the palette', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  fireEvent.click(screen.getByRole('dialog', { name: 'Command palette' }), { clientX: 400, clientY: 400 })
  expect(dialog()).toBeNull()
})

test('only installed apps are offered, with their detail path', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [app('sonarr', true), app('radarr', false)] }) })
  mount()
  await open()

  await userEvent.type(combobox(), 'sonarr')
  const sonarr = await screen.findByRole('option', { name: /sonarr/ })
  expect(sonarr).toHaveTextContent('/apps/sonarr')

  await userEvent.clear(combobox())
  await userEvent.type(combobox(), 'radarr')
  expect(screen.getByText('No destination matches “radarr”.')).toBeInTheDocument()
})

const STACKS = res({ stacks: [
  stack('media', 'Media servers', 2, [member('plex', { installed: true, state: 'running' }), member('jellyfin')]),
  stack('manage', 'Management', 9, [member('heimdall')]),
  stack('arr', 'Media automation', 1, [member('sonarr', { installed: true, state: 'running' })]), // complete
] })

test('an Install entry per stack that is not complete opens the Store on that stack', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }), 'GET /api/stacks': STACKS })
  mount()
  await open()
  await userEvent.type(combobox(), 'install m') // not just "install": the sidebar's "Installed" matches that
  const options = await screen.findAllByRole('option')
  expect(options.map((o) => o.querySelector('.palette-name')?.textContent)).toEqual(['Install Media servers', 'Install Management'])
  expect(options[1]).toHaveTextContent('/store?stack=manage')
  expect(screen.queryByRole('option', { name: /Media automation/ })).toBeNull() // every member installed

  await userEvent.click(options[1])
  expect(screen.getByTestId('where')).toHaveTextContent('/store?stack=manage')
  expect(screen.getByText('store page')).toBeInTheDocument()
  expect(dialog()).toBeNull()
})

test('the Install entries follow the destinations and apps, and a path search for the Store does not list them', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }), 'GET /api/stacks': STACKS })
  mount()
  await open()
  expect(await screen.findByText('28 results')).toBeInTheDocument() // 26 destinations + 2 Install entries
  expect(screen.getByText('Showing 12 of 28 results. Type to narrow.')).toBeInTheDocument()

  await userEvent.type(combobox(), 'store')
  expect(screen.getByRole('option', { name: /^Store/ })).toBeInTheDocument()
  expect(screen.queryByRole('option', { name: /Install/ })).toBeNull()
})

test('without /api/stacks there are no Install entries', async () => {
  stubFetch({ 'GET /api/apps': res({ apps: [] }) })
  mount()
  await open()
  await userEvent.type(combobox(), 'install m')
  expect(screen.queryByRole('option')).toBeNull()
})
