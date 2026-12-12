/* the dashboard's "By stack" view: reads /api/stacks only while chosen, hides stacks with nothing
   installed, and names each member's state in its dot. */
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../test/helpers'
import { StackView } from './StackView'

afterEach(() => vi.unstubAllGlobals())

const stack = (over: Record<string, unknown> = {}) => ({
  id: 'media', title: 'Media',
  rollup: { installed: 2, total: 3, running: 1, attention: 1, links_ok: 4, links_warn: 1, links_fail: 0 },
  members: [
    { id: 'plex', name: 'Plex', state: 'running', installed: true },
    { id: 'sonarr', name: 'Sonarr', state: 'stopped', installed: false },
  ],
  ...over,
})

test('a first load says so before the answer', () => {
  stubFetch({ 'GET /api/stacks': res({ stacks: [] }) })
  render(<MemoryRouter><StackView /></MemoryRouter>)
  expect(screen.getByText('Loading...')).toBeInTheDocument()
})

test('only stacks with an installed app are listed, with member dots and the roll-up', async () => {
  stubFetch({
    'GET /api/stacks': res({ stacks: [
      stack(),
      stack({ id: 'empty', title: 'Empty', rollup: { installed: 0, total: 1, running: 0, attention: 0, links_ok: 0, links_warn: 0, links_fail: 0 } }),
    ] }),
  })
  render(<MemoryRouter><StackView /></MemoryRouter>)
  const list = await screen.findByRole('list', { name: 'Stacks' })
  expect(list).toHaveTextContent('Media')
  expect(list).not.toHaveTextContent('Empty')
  expect(screen.getByRole('link', { name: 'Media' })).toHaveAttribute('href', '/apps')
  expect(screen.getByRole('img', { name: 'Plex running' })).toBeInTheDocument()
  expect(list).toHaveTextContent('2 of 3 installed · 1 running')
  expect(list).toHaveTextContent('1 needs attention')
  expect(list).toHaveTextContent('links 4 ok / 1 warn / 0 fail')
})

test('nothing installed points at the store, and a failed read is an alert', async () => {
  stubFetch({ 'GET /api/stacks': res({ stacks: [stack({ rollup: { installed: 0, total: 1, running: 0, attention: 0, links_ok: 0, links_warn: 0, links_fail: 0 } })] }) })
  const { unmount } = render(<MemoryRouter><StackView /></MemoryRouter>)
  expect(await screen.findByText(/No installed app belongs to a stack yet\./)).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Open the store' })).toHaveAttribute('href', '/store')
  unmount()

  stubFetch({ 'GET /api/stacks': res({ message: 'stacks down' }, 500) })
  render(<MemoryRouter><StackView /></MemoryRouter>)
  expect(await screen.findByRole('alert')).toHaveTextContent('stacks down')
})
