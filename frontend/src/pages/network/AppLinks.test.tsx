/* app ids as in-app links (never a raw href), more than five fold into a native details, and the
   wildcard flag carries words and a screen-reader warning, not colour alone. */
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import { AppLinks, Wildcard } from './AppLinks'

const at = (ui: ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>)

test('no app is the word none', () => {
  at(<AppLinks ids={[]} />)
  expect(screen.getByText('none')).toBeInTheDocument()
})

test('every id is a link whose path is encoded, not a raw address', () => {
  at(<AppLinks ids={['plex', 'a/b']} />)
  expect(screen.getByRole('link', { name: 'plex' })).toHaveAttribute('href', '/apps/plex')
  expect(screen.getByRole('link', { name: 'a/b' })).toHaveAttribute('href', '/apps/a%2Fb')
})

test('five stay inline; six fold into a details summary', () => {
  const five = ['a', 'b', 'c', 'd', 'e']
  const { container, unmount } = at(<AppLinks ids={five} />)
  expect(container.querySelector('details')).toBeNull()
  unmount()

  const { container: many } = at(<AppLinks ids={[...five, 'f']} />)
  expect(many.querySelector('details')).not.toBeNull()
  expect(screen.getByText('6 apps')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'f' })).toHaveAttribute('href', '/apps/f')
})

test('the wildcard flag is words plus a warning for a screen reader', () => {
  const { container } = render(<Wildcard />)
  expect(screen.getByText('all interfaces')).toBeInTheDocument()
  expect(screen.getByText('Warning')).toHaveClass('sr-only')
  expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true')
})
