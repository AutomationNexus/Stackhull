/* the Store's grouping, search, switch-group membership and stack ordering. */
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { dualWarning, groupApps, inStackOrder, matches, memberships, onlyOneNote, stackLabel, stackTitle } from './groups'

const app = (id: string, group: string, over: Record<string, unknown> = {}) =>
  ({ id, name: id, group, ...over } as unknown as Schemas['AppSummary'])

test('groupApps: manifest groups in first-seen order, builtin and custom left out', () => {
  const groups = groupApps([
    app('sonarr', 'arr'), app('qbit', 'downloads'), app('radarr', 'arr'),
    app('docker', 'builtin'), app('mine', 'custom'),
  ])
  expect([...groups.keys()]).toEqual(['arr', 'downloads'])
  expect(groups.get('arr')?.map((a) => a.id)).toEqual(['sonarr', 'radarr'])
  expect(groupApps().size).toBe(0)
})

test('matches: an empty query matches all, otherwise a case-insensitive substring of any word', () => {
  expect(matches('', 'Sonarr', 'downloads')).toBe(true)
  expect(matches('  ', 'Sonarr')).toBe(true)
  expect(matches('ARR', 'sonarr', 'arr automation')).toBe(true)
  expect(matches('down', 'sonarr', 'downloads')).toBe(true)
  expect(matches('plex', 'sonarr', 'downloads')).toBe(false)
})

const group = (over: Partial<Record<string, unknown>> = {}) => ({
  id: 'arr', title: 'Arr automation', exclusive: true, installed: [], members: ['sonarr', 'radarr'],
  parked: [], active_switch: null, ...over,
} as unknown as Schemas['SwitchGroupOut'])

test('memberships: the single installed rival is the holder, and a switch is possible only when listed', () => {
  const apps = [app('radarr', 'arr', { switch: { can_switch_from: ['sonarr'] } })]
  const m = memberships([group({ installed: ['sonarr'] })], apps)
  expect(m.get('radarr')).toMatchObject({ holder: 'sonarr', canSwitch: true, note: null })
  expect(m.get('sonarr')?.holder).toBeNull()
})

test('memberships: a parked app or a running switch names why there is no switch', () => {
  const apps = [app('radarr', 'arr', { switch: { can_switch_from: ['sonarr'] } })]
  const parked = memberships([group({ installed: ['sonarr'], parked: ['radarr'] })], apps).get('radarr')
  expect(parked?.canSwitch).toBe(false)
  expect(parked?.note).toMatch(/parked after a switch/)

  const busy = memberships([group({ installed: ['sonarr'], active_switch: 'job-7' })], apps).get('radarr')
  expect(busy?.canSwitch).toBe(false)
  expect(busy?.note).toMatch(/switch of the Arr automation is running/)
})

test('memberships: an inclusive group never holds a rival, and an app that lists no source cannot switch', () => {
  expect(memberships([group({ exclusive: false, installed: ['sonarr'] })], []).get('radarr')?.holder).toBeNull()
 expect(memberships([group({ installed: ['sonarr'] })], []).get('radarr')?.canSwitch).toBe(false)
})

test('onlyOneNote and dualWarning name the group and the holder', () => {
  expect(onlyOneNote('Arr automation', 'sonarr')).toBe(
    'Only one Arr automation at a time: sonarr is installed. Switch instead.')
  expect(dualWarning(group({ installed: ['sonarr', 'radarr'] }))).toMatch(
    /sonarr and radarr are both installed, but only one Arr automation at a time is supported/)
})

const stack = (id: string, title: string) => ({ id, title } as unknown as Schemas['StackOut'])

test('stackTitle and stackLabel: the known title, the id, and the two non-stack groups', () => {
  expect(stackTitle('arr', [stack('arr', 'Arr automation')])).toBe('Arr automation')
  expect(stackTitle('missing', [stack('arr', 'Arr automation')])).toBe('missing')
  expect(stackLabel('builtin', [])).toBe('Built in')
  expect(stackLabel('custom', [])).toBe('Custom')
  expect(stackLabel('arr', [stack('arr', 'Arr automation')])).toBe('Arr automation')
})

test('inStackOrder: the server order first, unknown ids after it in first-seen order', () => {
  const entries = new Map([['downloads', 1], ['arr', 2], ['extra', 3]])
  expect(inStackOrder(entries, [stack('arr', 'Arr'), stack('downloads', 'Downloads')]))
    .toEqual([['arr', 2], ['downloads', 1], ['extra', 3]])
  expect(inStackOrder(entries, [])).toEqual([['downloads', 1], ['arr', 2], ['extra', 3]])
})
