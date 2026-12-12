/* WP-337(d): the switch rules (D30): the data-loss text, the parked states and which side a finalize deletes. */
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { DATA_LOSS, PENDING, parkedSide } from './switchRules'

const sw = (state: string) => ({ state, from_app: 'sonarr', to_app: 'radarr' } as unknown as Schemas['SwitchOut'])

test('the data-loss text is the rollback warning sentence and is never empty', () => {
  expect(DATA_LOSS).toMatch(/data created in the new app during the window is lost/)
  expect(DATA_LOSS.length).toBeGreaterThan(40)
})

test('parked, interrupted and rolled back are the states a banner shows for', () => {
  expect(PENDING).toEqual(['parked', 'interrupted', 'rolled_back'])
})

test('a parked switch deletes the from app; a rolled-back one deletes the to app', () => {
  expect(parkedSide(sw('parked'))).toBe('sonarr')
  expect(parkedSide(sw('rolled_back'))).toBe('radarr')
})
