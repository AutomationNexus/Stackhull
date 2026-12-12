/* what a routed page shows while its chunk loads: a busy skeleton and an announced status. */
import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import { PageFallback } from './PageFallback'

test('the loading state is announced, and the skeleton is outside the status so it is read', () => {
  const { container } = render(<PageFallback />)
  const status = screen.getByRole('status')
  expect(status).toHaveTextContent('Loading page')
  const busy = container.querySelector('[aria-busy="true"]')
  expect(busy).not.toBeNull()
  expect(status.parentElement).toBe(busy?.parentElement)
  expect(busy?.contains(status)).toBe(false)
  expect(container.querySelectorAll('.skeleton').length).toBeGreaterThan(1)
})
