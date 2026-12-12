import { expect, test } from 'vitest'
import { attentionItem } from '../../test/attention'
import { groupBySeverity, kindIcon, safeAction } from './model'

// Test 6: `action.to` is the one server string that becomes a link, and `safeAction` is its only gate.
test('safeAction keeps an in-app path, query string included', () => {
  for (const to of ['/apps/sonarr?tab=Logs', '/', '/jobs?status=failed&kind=app.install&app_id=sonarr', '/settings/domain']) {
    expect(safeAction({ label: 'Open it', to }), to).toEqual({ label: 'Open it', to })
  }
})

test('safeAction drops every address that could leave the app or break the router', () => {
  const hostile = [
    '//evil.example.com', 'https://evil.example.com', 'http://evil.example.com/x', 'javascript:alert(1)',
    'data:text/html,x', '/a b', '/a\\b', '/a\tb', '/a\nb', '', 'apps/sonarr', '/x//y', '\\\\evil.example.com',
  ]
  for (const to of hostile) expect(safeAction({ label: 'Open it', to }), JSON.stringify(to)).toBeNull()
})

test('safeAction drops a missing or malformed action instead of guessing', () => {
  expect(safeAction(null)).toBeNull()
  expect(safeAction(undefined)).toBeNull()
  for (const to of [null, undefined, 42, true, {}, ['/apps']]) {
    expect(safeAction({ label: 'Open it', to } as never), String(to)).toBeNull()
  }
  expect(safeAction({ label: '', to: '/apps' })).toBeNull() // a link with no name is not a link
  expect(safeAction({ label: 7, to: '/apps' } as never)).toBeNull()
  expect(safeAction('/apps' as never)).toBeNull()
})

// Test 5: the kind list is open-ended; a kind this build has never heard of is a row, not a crash.
test('kindIcon falls back to one generic icon for any unknown kind', () => {
  const generic = kindIcon('zzz.future')
  expect(typeof generic).toBe('function')
  for (const kind of ['', 'ports.legacy', '__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    expect(kindIcon(kind), kind).toBe(generic)
  }
  expect(kindIcon(undefined as never)).toBe(generic)
})

test('every kind the server sends today has its own icon', () => {
  const generic = kindIcon('zzz.future')
  const kinds = [
    'app.unhealthy', 'app.exited', 'docker.unreachable', 'vpn.namespace', 'vpn.tunnel', 'job.failed',
    'jobs.interrupted', 'jobs.stalled', 'jobs.overdue', 'update.available', 'update.interrupted',
    'selfupdate.available', 'selfupdate.failed', 'cert.expiring', 'backup.stale', 'doctor.failing', 'disk.low',
    'net.segment', 'exposure.rolled_back', 'source.error',
  ]
  for (const kind of kinds) expect(kindIcon(kind), kind).not.toBe(generic)
})

test('kinds about the same thing share an icon', () => {
  const pairs = [
    ['app.exited', 'docker.unreachable'], ['vpn.namespace', 'vpn.tunnel'], ['job.failed', 'jobs.interrupted'],
    ['jobs.stalled', 'jobs.overdue'], ['update.available', 'update.interrupted'],
    ['selfupdate.available', 'selfupdate.failed'],
  ]
  for (const [a, b] of pairs) expect(kindIcon(b), `${a} / ${b}`).toBe(kindIcon(a))
  expect(kindIcon('jobs.interrupted')).not.toBe(kindIcon('jobs.overdue')) // a stopped job is not a late one
})

test('groupBySeverity returns the non-empty groups, critical first, keeping the server order inside a group', () => {
  const items = [
    attentionItem({ id: 'c1', severity: 'critical' }),
    attentionItem({ id: 'w1', severity: 'warning' }),
    attentionItem({ id: 'w2', severity: 'warning' }),
    attentionItem({ id: 'i1', severity: 'info' }),
  ]
  expect(groupBySeverity(items).map((g) => [g.severity, g.items.map((i) => i.id)])).toEqual([
    ['critical', ['c1']], ['warning', ['w1', 'w2']], ['info', ['i1']],
  ])
  expect(groupBySeverity(items.filter((i) => i.severity !== 'warning')).map((g) => g.severity)).toEqual(['critical', 'info'])
  expect(groupBySeverity([])).toEqual([])
})

test('groupBySeverity files a severity it does not know under info instead of dropping the item', () => {
  const odd = attentionItem({ id: 'x', severity: 'catastrophic' as never })
  expect(groupBySeverity([odd]).map((g) => [g.severity, g.items.map((i) => i.id)])).toEqual([['info', ['x']]])
})
