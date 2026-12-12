/* the dry-run report as the operator reviews it: blockers and warnings in words, the plan and edge
   mapping rows, the removal/ownership/downtime sections, a stale or used stamp, and a failed collector's notice. */
import { render, screen, within } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { ReportView } from './MigrationReport'

const generated_at = '2026-01-02T03:04:05Z'
const generated = `Generated ${new Date(generated_at).toLocaleString()}`

const report = {
  generated_at,
  blockers: [{ section: 'edge', code: 'busy', message: 'The edge is busy.', hint: 'Stop it first.' }],
  sections: [
    {
      n: 5, name: 'edge', status: 'ok', warnings: ['one warning'], data: { routers: [
        { router: 'r1', host: 'h1', app: 'App', mappable: true, host_changed: true },
        { router: 'r2', host: '', app: '', container: 'c', mappable: false, reason: 'no route' },
      ] },
    },
    {
      n: 7, name: 'links', status: 'ok', warnings: [], data: { links: [
        { app: 'plex', name: 'Plex', kind: 'link_net', host: 'h', port: 32400, class: 'takeover', rename: 'Plex2' },
        { app: 'x', name: 'X', class: 'remove' },
        { app: 'y', name: 'Y', class: 'untouched' },
      ] },
    },
    {
      n: 8, name: 'ownership', status: 'ok', warnings: [],
      data: { truncated: true, roots: [{ label: 'Data', root: '/data', wrong: 2, entries: 5, wrong_bytes: 1024, owners: { 1000: 2 } }] },
    },
    { n: 9, name: 'removals', status: 'ok', warnings: [], data: { orphan_config_dirs: ['/cfg/orphan'], left_behind: ['/srv/old'] } },
    {
      n: 10, name: 'downtime', status: 'ok', warnings: [],
      data: { total_s: 200, edge_swap_s: 90, apps: [{ app: 'plex', stop_s: 5, chown_s: 65, health_timeout_s: 120, assumed_health: true }] },
    },
  ],
  plan: {
    apps: [{ app_id: 'plex', v1_container: 'plex-v1', image: 'plex:1' }],
    removals: { containers: [{ container: 'old', kind: 'link_net', kept_dirs: ['/data/old'] }], units: ['unit1'] },
  },
} as unknown as Schemas['DryRunReportOut']

test('the report reads blockers, warnings, the plan and each section in words', () => {
  render(<ReportView report={report} stale={false} />)
  const panel = screen.getByRole('region', { name: 'Dry-run report' })
  expect(panel).toHaveTextContent(generated)
  expect(screen.getByRole('heading', { name: 'Blockers (1)' })).toBeInTheDocument()
  expect(panel).toHaveTextContent('The edge is busy. Stop it first.')
  expect(screen.getByRole('heading', { name: 'Warnings (1)' })).toBeInTheDocument()
  expect(panel).toHaveTextContent('edge: one warning')
  expect(panel).toHaveTextContent('plex-v1')
  expect(panel).toHaveTextContent('plex:1')
})

test('the edge mapping says mapped, moved host, and why not', () => {
  render(<ReportView report={report} stale={false} />)
  const edge = screen.getByRole('region', { name: 'Edge mapping' })
  expect(edge).toHaveTextContent('mapped, the host changes')
  expect(edge).toHaveTextContent('not mapped: no route')
  expect(within(edge).getByText('c')).toBeInTheDocument()
})

test('removals keep their directories, takeovers are counted by class, ownership totals, downtime reads as seconds', () => {
  render(<ReportView report={report} stale={false} />)
  const removals = screen.getByRole('region', { name: 'Removals' })
  expect(removals).toHaveTextContent('Removals (1)')
  expect(removals).toHaveTextContent('Stopped and removed; their directories are kept.')
  expect(removals).toHaveTextContent('old (link net): kept /data/old')
  expect(removals).toHaveTextContent('v1 units: unit1')
  expect(removals).toHaveTextContent('Config directories no container uses (never deleted): /cfg/orphan')
  expect(removals).toHaveTextContent('Left behind (kept): /srv/old')

  const take = screen.getByRole('region', { name: 'Takeovers' })
  expect(take).toHaveTextContent('1 taken over, 1 removed, 1 left untouched.')
  expect(take).toHaveTextContent('Plex (link net)')
  expect(take).toHaveTextContent('taken over, renamed Plex2')
  expect(take).toHaveTextContent('h:32400')

  const own = screen.getByRole('region', { name: 'Ownership' })
  expect(own).toHaveTextContent('2 entries change owner to 911:911 at least (a scan stopped at its time budget).')
  expect(own).toHaveTextContent('2 of 5')
  expect(own).toHaveTextContent('1.0 KiB')
  expect(own).toHaveTextContent('1000=2')

  const down = screen.getByRole('region', { name: 'Downtime estimate' })
  expect(down).toHaveTextContent('At most about 3 min 20 s in total, one app at a time; the edge swap takes about 1 min 30 s. These are estimates.')
  expect(down).toHaveTextContent('1 min 5 s')
  expect(down).toHaveTextContent('2 min (assumed)')
})

test('a stale report says so; a used one says that instead', () => {
  const { rerender } = render(<ReportView report={report} stale />)
  expect(screen.getByText(/older than 1 hour: run the dry-run again/)).toBeInTheDocument()
  rerender(<ReportView report={report} stale={false} used />)
  expect(screen.getByText(/used by the earlier run: run the dry-run again/)).toBeInTheDocument()
})

test('a collector that failed is a notice in its section, not a blank table', () => {
  const failed = {
    ...report,
    blockers: [],
    sections: [{ n: 9, name: 'removals', status: 'error', error: 'disk read failed', warnings: [] }],
  } as unknown as Schemas['DryRunReportOut']
  render(<ReportView report={failed} stale={false} />)
  expect(screen.getByRole('region', { name: 'Removals' })).toHaveTextContent(
    "Not collected: the dry-run's removals section failed (disk read failed).",
  )
  expect(screen.queryByText('Stopped and removed; their directories are kept.')).toBeNull()
})
