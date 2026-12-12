/* the dashboard's backup panel: the newest set by `started_at` (not the API's order), its size and
   encryption word, and the next scheduled run. */
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { BackupsPanel } from './BackupsPanel'
import type { Query } from './query'

const sets = (data?: Schemas['BackupOut'][], error?: string): Query<Schemas['BackupOut'][]> => ({ data, error, reload: () => undefined })
const schedules = (data?: Schemas['ScheduleOut'][], error?: string): Query<Schemas['ScheduleOut'][]> => ({ data, error, reload: () => undefined })

const two = [
  { id: 'older', status: 'ok', started_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:10:00Z', size: 1024, encrypted: true },
  { id: 'newer', status: 'warn', started_at: '2026-01-02T00:00:00Z', finished_at: null, size: 2048, encrypted: false },
] as unknown as Schemas['BackupOut'][]

test('the newest set is read by started_at, never by the list order', () => {
  const { container } = render(<MemoryRouter>
    <BackupsPanel sets={sets(two)} schedules={schedules([{ name: 'backups.run', next_run: '2026-01-03T00:00:00Z' }] as unknown as Schemas['ScheduleOut'][])} />
  </MemoryRouter>)
  const kv = screen.getByLabelText('Last backup')
  expect(kv).toHaveTextContent('newer')
  expect(kv).toHaveTextContent('never') // finished_at null
  expect(kv).toHaveTextContent('2.0 KiB')
  expect(within(kv as HTMLElement).getByText('unencrypted')).toBeInTheDocument()
  expect(container.textContent).not.toContain('older')
  expect(screen.getByText('Next run 2026-01-03 00:00 UTC.')).toBeInTheDocument()
})

test('no set and no schedule each say so; errors are alerts', () => {
  const { rerender } = render(<MemoryRouter><BackupsPanel sets={sets([])} schedules={schedules([])} /></MemoryRouter>)
  expect(screen.getByText('No backup set yet.')).toBeInTheDocument()
  expect(screen.getByText('Backups are not scheduled.')).toBeInTheDocument()
  rerender(<MemoryRouter><BackupsPanel sets={sets(undefined, 'sets down')} schedules={schedules(undefined, 'schedules down')} /></MemoryRouter>)
  expect(screen.getByText('sets down')).toBeInTheDocument()
  expect(screen.getByText('schedules down')).toBeInTheDocument()
})

test('an encrypted set says encrypted in words, and links to its page', () => {
  render(<MemoryRouter>
    <BackupsPanel sets={sets([two[0]])} schedules={schedules([])} />
  </MemoryRouter>)
  expect(screen.getByText('encrypted')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Open Backups' })).toHaveAttribute('href', '/settings/backups')
})
