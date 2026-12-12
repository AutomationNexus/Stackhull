/* the dashboard's activity panel: the newest ten rows with the shared UTC stamp, a way to the full
   audit log, and the empty/error answers. */
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { ActivityPanel } from './ActivityPanel'
import type { Query } from './query'

const q = (data?: Schemas['ActivityList'], error?: string): Query<Schemas['ActivityList']> => ({ data, error, reload: () => undefined })
const item = (id: number) => ({ id, ts: '2026-01-02T03:04:05Z', action: `app.start:${id}`, target: `app-${id}`, actor: 'admin' })

test('the newest ten rows keep the UTC stamp and link to the full log', () => {
  render(<MemoryRouter><ActivityPanel activity={q({ items: Array.from({ length: 12 }, (_, i) => item(i)) } as unknown as Schemas['ActivityList'])} /></MemoryRouter>)
  const table = screen.getByRole('table', { name: 'Recent activity' })
  expect(within(table).getAllByRole('row')).toHaveLength(11) // header + ten
  expect(within(table).getAllByText('2026-01-02 03:04 UTC')).toHaveLength(10)
  expect(within(table).queryByText('app.start:11', { exact: false })).toBeNull() // the eleventh row is not shown
  expect(screen.getByRole('link', { name: 'Open audit log' })).toHaveAttribute('href', '/audit')
})

test('no rows is its own sentence, and an error is an alert beside it', () => {
  const { rerender } = render(<MemoryRouter><ActivityPanel activity={q({ items: [] } as unknown as Schemas['ActivityList'])} /></MemoryRouter>)
  expect(screen.getByText('No activity yet')).toBeInTheDocument()
  rerender(<MemoryRouter><ActivityPanel activity={q(undefined, 'activity is down')} /></MemoryRouter>)
  expect(screen.getByRole('alert')).toHaveTextContent('activity is down')
})

test('a first load is busy, not empty', () => {
  render(<MemoryRouter><ActivityPanel activity={q()} /></MemoryRouter>)
  expect(screen.getByRole('region', { name: 'Recent activity' })).toHaveAttribute('aria-busy', 'true')
})
