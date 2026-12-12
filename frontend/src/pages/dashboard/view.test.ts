/* the remembered apps view, split out of the old helpers.test.ts so the inventory sees a co-located
   test for view.ts. */
import { afterEach, expect, test, vi } from 'vitest'
import { APP_VIEW_KEY, readView, writeView } from './view'

afterEach(() => {
  vi.restoreAllMocks()
  localStorage.clear()
})

test('the default is the grid, and an unknown stored value falls back to it', () => {
  expect(readView()).toBe('grid')
  localStorage.setItem(APP_VIEW_KEY, 'nonsense')
  expect(readView()).toBe('grid')
})

test('table and stack choices round-trip through storage', () => {
  writeView('table')
  expect(localStorage.getItem(APP_VIEW_KEY)).toBe('table')
  expect(readView()).toBe('table')
  writeView('stack')
  expect(readView()).toBe('stack')
  writeView('grid')
  expect(readView()).toBe('grid')
})

test('a browser that refuses storage still gets a working fallback', () => {
  vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
    throw new Error('blocked')
  })
  expect(readView()).toBe('grid')
  vi.restoreAllMocks()

  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
    throw new Error('blocked')
  })
  expect(() => writeView('table')).not.toThrow()
})
