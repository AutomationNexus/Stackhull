/* the setup wizard's step table and its small pure helpers. */
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { sent, res, stubFetch } from '../../test/helpers'
import { STEPS, newShared, preflight, put } from './steps'

afterEach(() => vi.unstubAllGlobals())

const status = (over: Partial<Record<string, boolean>> = {}) =>
  ({ admin: false, storage: false, network: false, domain: false, ...over } as unknown as Schemas['SetupStatus'])

test('the wizard steps keep their order and ids', () => {
  expect(STEPS.map((s) => s.id)).toEqual(['token', 'admin', 'hardware', 'storage', 'network', 'domain-certs', 'updates', 'apps', 'review', 'install'])
  expect(STEPS[0].isComplete(status({ admin: true }))).toBe(true)
  expect(STEPS[1].isComplete(status())).toBe(false)
})

test('isComplete follows the status flags, and the last three steps are never complete', () => {
  expect(STEPS.find((s) => s.id === 'storage')?.isComplete(status({ storage: true }))).toBe(true)
  expect(STEPS.find((s) => s.id === 'network')?.isComplete(status())).toBe(false)
  expect(STEPS.find((s) => s.id === 'domain-certs')?.isComplete(status({ domain: true }))).toBe(true)
  // Preferences and the read-only hardware check have no setup-status flag: they never block a resume.
  expect(STEPS.find((s) => s.id === 'hardware')?.isComplete(status())).toBe(true)
  expect(STEPS.find((s) => s.id === 'updates')?.isComplete(status())).toBe(true)
  for (const id of ['apps', 'review', 'install']) expect(STEPS.find((s) => s.id === id)?.isComplete(status({ admin: true }) as never)).toBe(false)
})

test('newShared starts empty and put merges a patch in place', () => {
  const shared = newShared()
  expect(shared).toEqual({ token: '', values: {}, fix: false, apps: [], acknowledge: [], order: [] })
  put(shared, { token: 't', apps: ['sonarr'] })
  expect(shared.token).toBe('t')
  expect(shared.apps).toEqual(['sonarr'])
  expect(shared.values).toEqual({})
})

test('preflight drops blank fields and posts the rest', async () => {
  const f = stubFetch({ 'POST /api/system/setup/preflight': (init) => {
    expect(JSON.parse(String(init.body))).toEqual({ config_root: '/srv/config', v4_subnet: '10.0.0.0/8' })
    return res({ ok: true })
  } })
  await preflight({ config_root: '/srv/config', data_root: '', v4_subnet: '10.0.0.0/8' })
  expect(sent(f, 'POST /api/system/setup/preflight')).toBeDefined()
})
