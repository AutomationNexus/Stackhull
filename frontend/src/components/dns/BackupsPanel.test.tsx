/* zone backups: the empty state, restore confirmation, the result counts, and the write-cap refusal's
   "Restore anyway" (force) path. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { BackupsPanel } from './BackupsPanel'

const backup = (over: Record<string, unknown> = {}) => ({
  id: 1, taken_at: '2026-12-01 10:00', reason: 'before a write', record_count: 4, ...over,
} as unknown as Schemas['DnsBackupOut'])

afterEach(() => vi.unstubAllGlobals())

test('no backups says so instead of an empty table', async () => {
  stubFetch({ 'GET /api/dns/backups': res([]) })
  render(<BackupsPanel onChanged={vi.fn()} />)
  expect(await screen.findByText('No backups yet. One is taken before every write.')).toBeInTheDocument()
  expect(screen.queryByRole('table')).toBeNull()
})

test('restore asks first, then reports applied/failed/skipped and reloads the page data', async () => {
  const f = stubFetch({
    'GET /api/dns/backups': res([backup()]),
    'POST /api/dns/backups/1/restore': res({ applied: 2, failed: 0, skipped: 1 }),
  })
  const onChanged = vi.fn()
  render(<BackupsPanel onChanged={onChanged} />)
  fireEvent.click(await screen.findByRole('button', { name: 'Restore 2026-12-01 10:00' }))
  const ask = screen.getByRole('alertdialog', { name: 'Restore 2026-12-01 10:00?' })
  expect(ask).toHaveTextContent(/Records not owned by StackHull are left alone/)
  fireEvent.click(screen.getByRole('button', { name: 'Confirm restore' }))
  expect(await screen.findByRole('status')).toHaveTextContent('Restored: 2 applied, 0 failed, 1 skipped.')
  expect(onChanged).toHaveBeenCalledTimes(1)
  expect(JSON.parse(String(sent(f, 'POST /api/dns/backups/1/restore')?.body))).toEqual({})
})

test('a write-cap refusal offers Restore anyway, which sends force and can succeed', async () => {
  let n = 0
  const f = stubFetch({
    'GET /api/dns/backups': res([backup()]),
    'POST /api/dns/backups/1/restore': () => (++n === 1
      ? res({ code: 'conflict', message: 'The write cap is reached', detail: { status: 'refused' } }, 409)
      : res({ applied: 1, failed: 0, skipped: 0 })),
  })
  render(<BackupsPanel onChanged={vi.fn()} />)
  fireEvent.click(await screen.findByRole('button', { name: 'Restore 2026-12-01 10:00' }))
  fireEvent.click(screen.getByRole('button', { name: 'Confirm restore' }))
  expect(await screen.findByText('The write cap is reached')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Restore anyway' }))
  expect(await screen.findByRole('status')).toHaveTextContent('Restored: 1 applied, 0 failed, 0 skipped.')
  const restore = f.mock.calls.filter((c) => c[0] === '/api/dns/backups/1/restore').pop()
  expect(JSON.parse(String(restore?.[1]?.body))).toEqual({ force: true })
})
