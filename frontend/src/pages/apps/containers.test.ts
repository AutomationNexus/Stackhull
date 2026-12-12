/* the container keys the Logs and Shell tabs share. */
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { containerKeys, keyOf } from './containers'

const detail = (containers: { name: string }[]) =>
  ({ id: 'sonarr', containers } as unknown as Schemas['AppDetail'])

test('keyOf: main, a sidecar key, or the name itself when it does not belong to the app', () => {
  expect(keyOf('sonarr', 'cs-sonarr')).toBe('main')
  expect(keyOf('sonarr', 'cs-sonarr-proxy')).toBe('proxy')
  expect(keyOf('sonarr', 'cs-other')).toBe('cs-other')
})

test('containerKeys: the app containers mapped, main first when it lists none', () => {
  expect(containerKeys(detail([]))).toEqual(['main'])
  expect(containerKeys(detail([{ name: 'cs-sonarr' }, { name: 'cs-sonarr-proxy' }]))).toEqual(['main', 'proxy'])
})
