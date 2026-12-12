import { act, cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { AttentionProvider } from '../../hooks/useAttention'
import { NAV, NAV_ICONS } from '../../nav'
import { attentionDoc, manyItems } from '../../test/attention'
import { res, stubFetch } from '../../test/helpers'
import { Sidebar } from './Sidebar'

const URL = 'GET /api/system/attention'

beforeEach(() => {
  stubFetch({}) // a quiet host, unless a test answers otherwise
})
afterEach(() => vi.unstubAllGlobals())

function mount(rail = false, onToggleRail = vi.fn()) {
  return render(
    <MemoryRouter>
      <AttentionProvider>
        <Sidebar rail={rail} onToggleRail={onToggleRail} />
      </AttentionProvider>
    </MemoryRouter>,
  )
}

/** Let the attention request and its state updates settle. */
const settle = () => act(async () => { for (let i = 0; i < 8; i++) await Promise.resolve() })
const attentionLink = () => screen.getByRole('link', { name: /^Needs attention/ })

test('every nav entry is a link named by its label, grouped under its section heading', () => {
  mount()
  const nav = screen.getByRole('navigation', { name: 'StackHull main' })
  const links = within(nav).getAllByRole('link')
  expect(links).toHaveLength(NAV.length)
  expect(links.map((l) => l.getAttribute('aria-label'))).toEqual(NAV.map((n) => n.label))
  expect(links.map((l) => l.getAttribute('href'))).toEqual(NAV.map((n) => n.path))
  expect(within(nav).getAllByRole('heading').map((h) => h.textContent)).toEqual([...new Set(NAV.map((n) => n.section))])
})

test('in the rail every link keeps its accessible name', () => {
  mount(true)
  const nav = screen.getByRole('navigation', { name: 'StackHull main' })
  expect(within(nav).getAllByRole('link')).toHaveLength(NAV.length)
  expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-label', 'Dashboard')
})

test.each([false, true])('the brand mark and the product name are in the sidebar (rail: %s), and the nav is named for the product', (rail) => {
  mount(rail)
  const head = document.querySelector('.sidenav-head') as HTMLElement
  const brand = head.querySelector('.brand') as HTMLElement
  expect(brand.querySelector('svg.brand-mark')).not.toBeNull() // drawn in both states, never swapped out
  expect(brand.querySelector('.label')).toHaveTextContent('StackHull') // clipped by the rail's container query, still text
  expect(screen.getByRole('navigation', { name: 'StackHull main' }).getAttribute('aria-label')).toMatch(/StackHull/)
  expect(screen.getByRole('button', { name: rail ? 'Expand sidebar' : 'Collapse sidebar' })).toBeInTheDocument()
})

test('every nav entry has its glyph, and it renders inside the link', () => {
  for (const n of NAV) expect(NAV_ICONS[n.path], n.path).toBeTypeOf('function')
  mount()
  const dashboard = screen.getByRole('link', { name: 'Dashboard' })
  expect(dashboard.querySelector('svg')).not.toBeNull()
  expect(dashboard.querySelector('svg')).toHaveAttribute('aria-hidden', 'true') // the label names the link
})

test('the rail toggle names the next state and reports the current one', async () => {
  const onToggleRail = vi.fn()
  const full = mount(false, onToggleRail)
  const collapse = screen.getByRole('button', { name: 'Collapse sidebar' })
  expect(collapse).toHaveAttribute('aria-expanded', 'true')
  expect(collapse).toHaveAttribute('aria-controls', 'main-nav')
  await userEvent.click(collapse)
  expect(onToggleRail).toHaveBeenCalledTimes(1)

  full.unmount()
  mount(true, onToggleRail)
  expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute('aria-expanded', 'false')
})

// Test 10
test('the Needs attention entry is the second link, with its own glyph and no badge on a quiet host', async () => {
  mount()
  await settle()
  const links = within(screen.getByRole('navigation', { name: 'StackHull main' })).getAllByRole('link')
  expect(links[1]).toHaveAttribute('href', '/attention')
  expect(links[1]).toHaveAttribute('aria-label', 'Needs attention')
  expect(links[1].querySelector('svg')).not.toBeNull()
  expect(NAV_ICONS['/attention']).not.toBe(NAV_ICONS['/settings/notifications']) // a bell ring, not the settings bell
  expect(document.querySelector('.nav-badge')).toBeNull()
})

test('no badge while the first answer is on its way', () => {
  vi.stubGlobal('fetch', vi.fn(() => new Promise(() => undefined)))
  mount()
  expect(document.querySelector('.nav-badge')).toBeNull()
  expect(attentionLink()).toHaveAttribute('aria-label', 'Needs attention')
})

test('the badge counts critical and warning items, never info, and the link name carries the number', async () => {
  stubFetch({ [URL]: res(attentionDoc([
    ...manyItems(2, 'critical'), ...manyItems(1, 'warning'), ...manyItems(4, 'info'),
  ])) })
  mount()
  await settle()
  expect(document.querySelectorAll('.nav-badge')).toHaveLength(1) // this entry only
  const link = screen.getByRole('link', { name: 'Needs attention, 3 need attention' })
  expect(link).toHaveAttribute('href', '/attention')
  expect(link.querySelector('.nav-badge')).toHaveTextContent('3')
  expect(link).toHaveAttribute('title', 'Needs attention, 3 need attention')
  // every other entry keeps its plain label
  expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-label', 'Dashboard')
})

test('info items alone raise no badge', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(5, 'info'))) })
  mount()
  await settle()
  expect(document.querySelector('.nav-badge')).toBeNull()
  expect(attentionLink()).toHaveAttribute('aria-label', 'Needs attention')
})

test('the badge text and the name are both capped at 99+', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(120))) })
  mount()
  await settle()
  expect(document.querySelector('.nav-badge')).toHaveTextContent('99+')
  expect(attentionLink()).toHaveAttribute('aria-label', 'Needs attention, 99+ need attention')
})

// WCAG 2.5.3 (axe `label-content-name-mismatch`): axe joins the link's text nodes with no separator, so the label and
// the badge need a space between them, and the name must hold the visible words as one run ("attention 2", not "attention2").
const words = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()

test.each([3, 120])('the visible text of the link, with %i items, is contained in its accessible name', async (n) => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(n))) })
  mount()
  await settle()
  const link = attentionLink()
  expect(link.textContent).toBe(`Needs attention ${n > 99 ? '99+' : n}`)
  expect(words(link.getAttribute('aria-label') ?? '')).toContain(words(link.textContent ?? ''))
})

test('99 is shown as it is', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(99))) })
  mount()
  await settle()
  expect(document.querySelector('.nav-badge')).toHaveTextContent(/^99$/)
})

test('a first-load failure draws no badge', async () => {
  stubFetch({ [URL]: res({ code: 'internal', message: 'down' }, 500) })
  mount()
  await settle()
  expect(document.querySelector('.nav-badge')).toBeNull()
  expect(attentionLink()).toHaveAttribute('aria-label', 'Needs attention')
})

// detail pages keep their section highlighted; only the Dashboard (whose path is the prefix of every
// other one) needs an exact match.
function mountAt(route: string) {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <AttentionProvider>
        <Sidebar rail={false} onToggleRail={vi.fn()} />
      </AttentionProvider>
    </MemoryRouter>,
  )
}

test('/jobs/abc marks Jobs current, and only Jobs', () => {
  mountAt('/jobs/abc')
  const current = within(screen.getByRole('navigation', { name: 'StackHull main' }))
    .getAllByRole('link').filter((l) => l.getAttribute('aria-current') === 'page')
  expect(current.map((l) => l.getAttribute('aria-label'))).toEqual(['Jobs'])
})

test('/ marks only Dashboard, and /apps marks Installed but not Dashboard', () => {
  mountAt('/')
  expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
  expect(screen.getByRole('link', { name: 'Installed' })).not.toHaveAttribute('aria-current')

  cleanup()
  mountAt('/apps')
  expect(screen.getByRole('link', { name: 'Installed' })).toHaveAttribute('aria-current', 'page')
  expect(screen.getByRole('link', { name: 'Dashboard' })).not.toHaveAttribute('aria-current')
})

test('no NAV path is a segment prefix of another, so a prefix match cannot highlight two entries', () => {
  for (const a of NAV) {
    for (const b of NAV) {
      if (a.path === b.path) continue
      expect(b.path.startsWith(a.path === '/' ? '//' : `${a.path}/`), `${a.path} is a prefix of ${b.path}`).toBe(false)
    }
  }
})
