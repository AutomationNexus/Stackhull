/* extra networks: the list's empty state, a preview that only reads (apply=false), and the preview's
   findings carrying their tone and hint. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { ExtraNetworks } from './ExtraNetworks'

const extra = (over: Record<string, unknown> = {}) => ({
  name: 'media', driver: 'bridge', ipvlan_mode: 'l2', parent: 'eth1', v4_subnet: '192.168.50.0/24', v6_subnet: null,
  attached_apps: ['sonarr'], warnings: [], v4_gateway: null, v4_ip_range: null, v6_gateway: null, v6_ip_range: null,
  ...over,
} as unknown as Schemas['ExtraOut'])
const preview = (over: Record<string, unknown> = {}) => ({
  lines: ['network create media', 'attach sonarr'], findings: [
    { code: 'gateway', path: 'v4_gateway', status: 'warn', message: 'no gateway', hint: 'set one' },
  ],
  ...over,
} as unknown as Schemas['ExtraPreview'])

afterEach(() => vi.unstubAllGlobals())

test('the empty list is in words, with a blank create form disabled until named', async () => {
  stubFetch({ 'GET /api/network/extra': res({ extras: [] }) })
  render(<ExtraNetworks />)
  expect(await screen.findByText('No extra networks.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Preview' })).toBeDisabled()
})

test('a named network previews with apply=false, and the finding says its hint', async () => {
  const f = stubFetch({
    'GET /api/network/extra': res({ extras: [] }),
    'POST /api/network/extra': res(preview()),
  })
  render(<ExtraNetworks />)
  await screen.findByText('No extra networks.')
  fireEvent.change(screen.getByLabelText('Extra network name'), { target: { value: 'media' } })
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  const box = await screen.findByLabelText('Change preview')
  expect(box).toHaveTextContent('network create media')
  expect(box).toHaveTextContent('warn: no gateway (set one)')
  const body = JSON.parse(String(sent(f, 'POST /api/network/extra')?.body))
  expect(body.apply).toBe(false)
  expect(body.network).toMatchObject({ name: 'media', driver: 'bridge', ipvlan_mode: 'l2', parent: null })
})

test('the list shows where a network lives and who uses it; Edit locks the name and sends PUT', async () => {
  const f = stubFetch({
    'GET /api/network/extra': res({ extras: [extra()] }),
    'PUT /api/network/extra/media': res(preview()),
  })
  render(<ExtraNetworks />)
  expect(await screen.findByText('eth1, 192.168.50.0/24 · used by sonarr')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Edit media' }))
  expect(screen.getByRole('region', { name: 'Change media' })).toBeInTheDocument()
  const name = screen.getByLabelText('Extra network name')
  expect(name).toBeDisabled()
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  await vi.waitFor(() => expect(sent(f, 'PUT /api/network/extra/media')).toBeDefined())
})

test('a failed preview is an alert', async () => {
  stubFetch({
    'GET /api/network/extra': res({ extras: [] }),
    'POST /api/network/extra': res({ code: 'validation', message: 'subnet overlaps' }, 422),
  })
  render(<ExtraNetworks />)
  await screen.findByText('No extra networks.')
  fireEvent.change(screen.getByLabelText('Extra network name'), { target: { value: 'media' } })
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('subnet overlaps')
})
