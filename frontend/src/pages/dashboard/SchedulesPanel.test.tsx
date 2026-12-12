/* the schedule table: every trigger as one short phrase, the next run in the shared UTC stamp, and
   read-only rendering (no button that acts). */
import { render, screen, within } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import type { Query } from './query'
import { SchedulesPanel } from './SchedulesPanel'

const q = (data?: Schemas['ScheduleOut'][], error?: string): Query<Schemas['ScheduleOut'][]> => ({ data, error, reload: () => undefined })

const rows = [
  { name: 'backups.run', trigger: { kind: 'daily', at: '03:00' }, next_run: '2026-01-02T03:00:00Z' },
  { name: 'updates.check', trigger: { kind: 'interval', seconds: 21_600 }, next_run: null },
  { name: 'dns.refresh', trigger: { kind: 'interval', seconds: 300 }, next_run: null },
  { name: 'ticks', trigger: { kind: 'interval', seconds: 30 }, next_run: null },
  { name: 'manual', trigger: null, next_run: null },
] as unknown as Schemas['ScheduleOut'][]

test('each trigger is a phrase and the next run is a UTC stamp', () => {
  render(<SchedulesPanel schedules={q(rows)} />)
  const table = screen.getByRole('table', { name: 'Scheduled tasks' })
  expect(within(table).getByText('backups.run')).toBeInTheDocument()
  expect(within(table).getByText('daily at 03:00')).toBeInTheDocument()
  expect(within(table).getByText('every 6 h')).toBeInTheDocument()
  expect(within(table).getByText('every 5 min')).toBeInTheDocument()
  expect(within(table).getByText('every 30 s')).toBeInTheDocument()
  expect(within(table).getByText('manual only')).toBeInTheDocument()
  expect(within(table).getByText('2026-01-02 03:00 UTC')).toBeInTheDocument()
  expect(within(table).getAllByText('never')).toHaveLength(4)
  expect(within(table).queryByRole('button')).toBeNull() // run-now stays an API/CLI action
})

test('nothing scheduled is its own sentence, and an error is an alert', () => {
  const { rerender } = render(<SchedulesPanel schedules={q([])} />)
  expect(screen.getByText('Nothing is scheduled')).toBeInTheDocument()
  rerender(<SchedulesPanel schedules={q(undefined, 'schedules down')} />)
  expect(screen.getByRole('alert')).toHaveTextContent('schedules down')
})
