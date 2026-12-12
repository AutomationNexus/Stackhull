/* WP-337(d): the certificate levels and choice, split out of the old helpers.test.ts so the inventory sees a
   co-located test for cert.ts. */
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { certLevel, soonest } from './cert'

const cert = (over: Partial<Schemas['CertOut']> = {}): Schemas['CertOut'] => ({
  base_domain: null, challenge: null, days_left: 60, issuer: null, last_error: null, name: 'default',
  names: ['a.example.com'], not_after: null, serial: null, staging: false, status: 'active', version: 1,
  wildcard: false, ...over,
})

test('certLevel: amber under 30 days, red under 7 or after a failure', () => {
  expect(certLevel(cert({ days_left: 60 }))).toBe('ok')
  expect(certLevel(cert({ days_left: 30 }))).toBe('ok')
  expect(certLevel(cert({ days_left: 29 }))).toBe('warn')
  expect(certLevel(cert({ days_left: 7 }))).toBe('warn')
  expect(certLevel(cert({ days_left: 6 }))).toBe('bad')
  expect(certLevel(cert({ days_left: 60, status: 'failed' }))).toBe('bad')
  // Boundaries: expiring today (0) and tomorrow (1) are both bad; no known expiry is never bad.
  expect(certLevel(cert({ days_left: 0 }))).toBe('bad')
  expect(certLevel(cert({ days_left: 1 }))).toBe('bad')
  expect(certLevel(cert({ days_left: null }))).toBe('ok')
})

test('certLevel: a valid certificate whose last issue failed is at least amber', () => {
  expect(certLevel(cert({ days_left: 60, last_error: 'PreflightError: no challenge' }))).toBe('warn')
  expect(certLevel(cert({ days_left: 5, last_error: 'PreflightError: no challenge' }))).toBe('bad')
  expect(certLevel(cert({ days_left: 60, last_error: '' }))).toBe('ok')
})

test('soonest: a failed certificate wins, then the fewest days left', () => {
  const failed = cert({ name: 'other', status: 'failed', days_left: 90 })
  expect(soonest([cert({ days_left: 40 }), failed, cert({ days_left: 5 })])).toBe(failed)
  expect(soonest([cert({ name: 'a', days_left: 40 }), cert({ name: 'b', days_left: 5 })])?.name).toBe('b')
})

test('soonest: after a failed one, a certificate whose last issue failed wins', () => {
  const errored = cert({ name: 'errored', days_left: 80, last_error: 'PreflightError: x' })
  expect(soonest([cert({ name: 'a', days_left: 5 }), errored])).toBe(errored)
  expect(soonest([errored, cert({ name: 'failed', status: 'failed', days_left: 90 })])?.name).toBe('failed')
})

test('soonest: no expiry anywhere falls back to the first row, and no rows is undefined', () => {
  expect(soonest([cert({ name: 'a', days_left: null }), cert({ name: 'b', days_left: null })])?.name).toBe('a')
  expect(soonest([])).toBeUndefined()
  expect(soonest(undefined)).toBeUndefined()
})
