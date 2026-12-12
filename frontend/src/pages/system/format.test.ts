/* the system page formatting helpers. */
import { expect, test } from 'vitest'
import { bytes, duration, seconds, shortDigest } from './format'

test('bytes: binary units, one decimal above bytes', () => {
  expect(bytes(0)).toBe('0 B')
  expect(bytes(1023)).toBe('1023 B')
  expect(bytes(1024)).toBe('1.0 KiB')
  expect(bytes(1536)).toBe('1.5 KiB')
  expect(bytes(1024 ** 3)).toBe('1.0 GiB')
  expect(bytes(1024 ** 5)).toBe('1024.0 TiB') // the unit list ends at TiB
})

test('duration: whole days and hours', () => {
  expect(duration(0)).toBe('0d 0h')
  expect(duration(86_399)).toBe('0d 23h')
  expect(duration(90_000)).toBe('1d 1h')
})

test('seconds: seconds, minutes, or both', () => {
  expect(seconds(45)).toBe('45 s')
  expect(seconds(180)).toBe('3 min')
  expect(seconds(200)).toBe('3 min 20 s')
  expect(seconds(0)).toBe('0 s')
})

test('shortDigest: the first twelve hex digits, with or without the sha256 prefix', () => {
  expect(shortDigest('sha256:0123456789abcdef0123')).toBe('0123456789ab')
  expect(shortDigest('abcdef0123456789')).toBe('abcdef012345')
})
