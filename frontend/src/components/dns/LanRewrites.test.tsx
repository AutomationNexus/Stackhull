/* the LAN rewrites switch saves and reloads; an unloaded switch cannot be flipped. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, sent, stubFetch } from '../../test/helpers'
import { LanRewrites } from './LanRewrites'

afterEach(() => vi.unstubAllGlobals())

test('the saved value is shown, and flipping it PUTs and reloads', async () => {
  let n = 0
  const f = stubFetch({
    'GET /api/settings/dns': () => res({ lan_rewrites: ++n > 1 }),
    'PUT /api/settings/dns': res({}),
  })
  render(<LanRewrites />)
  const box = await screen.findByRole('checkbox', { name: 'LAN rewrites' })
  expect(box).not.toBeChecked()
  fireEvent.click(box)
  await vi.waitFor(() => expect(box).toBeChecked())
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/dns')?.body))).toEqual({ lan_rewrites: true })
  expect(f.mock.calls.filter((c) => c[0] === '/api/settings/dns' && (c[1]?.method ?? 'GET') === 'GET')).toHaveLength(2)
})

test('a failed read says why and the switch stays disabled', async () => {
  stubFetch({ 'GET /api/settings/dns': res({ code: 'internal', message: 'dns settings down' }, 500) })
  render(<LanRewrites />)
  expect(await screen.findByRole('alert')).toHaveTextContent('dns settings down')
  expect(screen.getByRole('checkbox', { name: 'LAN rewrites' })).toBeDisabled()
})
