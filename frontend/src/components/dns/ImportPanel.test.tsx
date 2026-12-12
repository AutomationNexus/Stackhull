/* importing reads the zone without writing, and only the picked suggestions are accepted. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { ImportPanel } from './ImportPanel'

const out = {
  records: [{}, {}, {}], queued: 2, notes: ['zone read'], suggestions: [
    { id: 's1', name: 'www', kind: 'A', value: '203.0.113.5', v6_suffix: null, note: 'looks like the panel' },
    { id: 's2', name: 'mail', kind: 'CNAME', value: 'mail.example.com', v6_suffix: null, note: null },
  ],
} as unknown as Schemas['DnsImportOut']

afterEach(() => vi.unstubAllGlobals())

test('the import status counts the live records and the queued adoptions', async () => {
  stubFetch({ 'POST /api/dns/import': res(out) })
  const onChanged = vi.fn()
  render(<ImportPanel onChanged={onChanged} />)
  fireEvent.click(screen.getByRole('button', { name: 'Import existing zone' }))
  expect(await screen.findByRole('status')).toHaveTextContent('3 live records read; 2 adopt proposals went to the review queue.')
  expect(screen.getByText('zone read')).toBeInTheDocument()
  expect(onChanged).toHaveBeenCalledTimes(1)
})

test('a picked suggestion is sent by id and the created count is reported', async () => {
  const f = stubFetch({
    'POST /api/dns/import': res(out),
    'POST /api/dns/import/accept': res([{ id: 1 }]),
  })
  render(<ImportPanel onChanged={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'Import existing zone' }))
  await screen.findByRole('button', { name: 'Accept selected' })
  expect(screen.getByRole('button', { name: 'Accept selected' })).toBeDisabled()
  fireEvent.click(screen.getByRole('checkbox', { name: 'Suggest www' }))
  expect(screen.getByRole('button', { name: 'Accept selected' })).toBeEnabled()
  fireEvent.click(screen.getByRole('button', { name: 'Accept selected' }))
  expect(await screen.findByText('1 manual rows created; they go through review before any change.')).toBeInTheDocument()
  expect(JSON.parse(String(sent(f, 'POST /api/dns/import/accept')?.body))).toEqual({ ids: ['s1'] })
})

test('off disables the read, and a failure is an alert', async () => {
  stubFetch({ 'POST /api/dns/import': res({ code: 'internal', message: 'Cloudflare said no' }, 500) })
  render(<ImportPanel onChanged={vi.fn()} off />)
  expect(screen.getByRole('button', { name: 'Import existing zone' })).toBeDisabled()
  render(<ImportPanel onChanged={vi.fn()} />)
  fireEvent.click(screen.getAllByRole('button', { name: 'Import existing zone' })[1])
  expect(await screen.findByRole('alert')).toHaveTextContent('Cloudflare said no')
})
