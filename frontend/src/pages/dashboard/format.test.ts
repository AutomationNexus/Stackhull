/* the dashboard's formatting helpers, split out of the old helpers.test.ts so the inventory sees a
   co-located test for format.ts. */
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { ago, pct, trigger, useByApp, when } from './format'

afterEach(() => vi.useRealTimers())

test('when: UTC with minute precision, in every timezone; absent or unparsable reads plainly', () => {
  expect(when('2026-01-02T03:04:05Z')).toBe('2026-01-02 03:04 UTC')
  expect(when(null)).toBe('never')
  expect(when(undefined)).toBe('never')
  expect(when('not a date')).toBe('not a date')
})

test('trigger: one phrase per kind, including the seconds fallback', () => {
  expect(trigger({ kind: 'daily', at: '03:30', jitter: 0 })).toBe('daily at 03:30')
  expect(trigger({ kind: 'interval', seconds: 21_600, jitter: 0 })).toBe('every 6 h')
  expect(trigger({ kind: 'interval', seconds: 300, jitter: 0 })).toBe('every 5 min')
  expect(trigger({ kind: 'interval', seconds: 90, jitter: 0 })).toBe('every 90 s')
  expect(trigger(null)).toBe('manual only')
})

test('ago: just now, minutes, hours or days; future and garbage read safely', () => {
  const NOW = Date.parse('2026-01-01T12:00:00Z')
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(NOW)
  const before = (ms: number) => new Date(NOW - ms).toISOString()
  expect(ago(before(20_000))).toBe('just now')
  expect(ago(before(5 * 60_000))).toBe('5 min ago')
  expect(ago(before(3 * 3_600_000))).toBe('3 h ago')
  expect(ago(before(2 * 86_400_000))).toBe('2 d ago')
  expect(ago(before(-90_000))).toBe('just now')
  expect(ago('not a date')).toBe('')
  expect(ago('')).toBe('')
})

test('pct: one decimal, and an em dash for no figure', () => {
  expect(pct(12.34)).toBe('12.3%')
  expect(pct(0)).toBe('0.0%')
  expect(pct(null)).toBe('—')
  expect(pct(undefined)).toBe('—')
})

test('useByApp: sums CPU and memory per app and ignores rows with no app', () => {
  const row = (over: Partial<Schemas['ContainerStats']>) => ({
    app: 'alpha', block_read_bytes: 0, block_write_bytes: 0, cpu_percent: 1, memory_limit: 0,
    memory_percent: 0, memory_used: 10, name: 'main', net_rx_bytes: 0, net_tx_bytes: 0, ...over,
  })
  const use = useByApp([
    row({ cpu_percent: 1.5, memory_used: 100 }),
    row({ name: 'sidecar', cpu_percent: 2.5, memory_used: 200 }),
    row({ app: 'beta', cpu_percent: null, memory_used: 50 }),
    row({ app: null, cpu_percent: 9, memory_used: 900 }),
  ])
  expect(use.alpha).toEqual({ cpu: 4, memory: 300 })
  expect(use.beta).toEqual({ cpu: null, memory: 50 })
  expect(use).not.toHaveProperty('null')
  expect(useByApp(undefined)).toEqual({})
  expect(useByApp([])).toEqual({})
})
