/* a stack's roll-up line: every figure has its word, and the dots are decorative. */
import { render } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../api/client'
import { StackRollup } from './StackRollup'

const rollup = (over: Partial<Record<string, number>> = {}) => ({
  installed: 3, total: 10, running: 2, attention: 1, links_ok: 4, links_warn: 1, links_fail: 0, ...over,
} as unknown as Schemas['StackRollup'])

test('the line says installed, running, attention and the three link figures', () => {
  const { container } = render(<StackRollup rollup={rollup()} />)
  expect(container.textContent).toBe(
    '3 of 10 installed · 2 running · 1 needs attention · links 4 ok / 1 warn / 0 fail')
  // decorative dots: the words above are the information
  for (const dot of container.querySelectorAll('.status-dot, [class*="dot"]')) {
    expect(dot).toHaveAttribute('aria-hidden', 'true')
  }
})

test('no attention is still said in words, and zeroes are shown', () => {
  const { container } = render(<StackRollup rollup={rollup({ installed: 0, total: 0, running: 0, attention: 0, links_ok: 0, links_warn: 0, links_fail: 0 })} />)
  expect(container.textContent).toBe('0 of 0 installed · 0 running · 0 needs attention · links 0 ok / 0 warn / 0 fail')
})
