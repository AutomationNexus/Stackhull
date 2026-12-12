import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useEffect } from 'react'
import { Link, MemoryRouter, Route, Routes, useNavigate } from 'react-router'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import type { Auth } from '../auth/context'
import { AuthContext } from '../auth/context'
import { NAV } from '../nav'
import { SystemInfoProvider } from '../hooks/useSystemInfo'
import { attentionDoc, manyItems } from '../test/attention'
import { auth } from '../test/render'
import { res, stubFetch } from '../test/helpers'
import { AppShell } from './AppShell'

beforeEach(() => {
  localStorage.clear()
  stubFetch({}) // the shell's system-info poll answers 404: the shell must render anyway
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.clear()
  delete document.documentElement.dataset.theme
})

function mount(over: Partial<Auth> = {}) {
  return renderShell(auth(over))
}

function renderShell(value: Auth) {
  return render(
    <AuthContext.Provider value={value}>
      <SystemInfoProvider>
        <MemoryRouter initialEntries={['/']}>
          <Routes>
            <Route element={<AppShell />}>
              <Route index element={<p>home page</p>} />
            </Route>
          </Routes>
        </MemoryRouter>
      </SystemInfoProvider>
    </AuthContext.Provider>,
  )
}

/** A `matchMedia` whose narrow-breakpoint answer the test controls; `resize` flips it and fires `change`. */
function stubViewport(narrow: boolean) {
  const state = { narrow }
  const listeners = new Set<() => void>()
  const query = {
    get matches() { return state.narrow },
    media: '(max-width: 1024px)',
    addEventListener: (_: string, cb: () => void) => listeners.add(cb),
    removeEventListener: (_: string, cb: () => void) => listeners.delete(cb),
  }
  vi.stubGlobal('matchMedia', vi.fn(() => query))
  return {
    resize(to: boolean) {
      state.narrow = to
      act(() => listeners.forEach((cb) => cb()))
    },
  }
}

/** Navigates on a `test-go` window event: a route change with no click and no focus move, like back/forward. */
function GoOnEvent() {
  const go = useNavigate()
  useEffect(() => {
    const onGo = (e: Event) => void go((e as CustomEvent<string>).detail)
    window.addEventListener('test-go', onGo)
    return () => window.removeEventListener('test-go', onGo)
  }, [go])
  return null
}

const goTo = (to: string) => act(() => { window.dispatchEvent(new CustomEvent('test-go', { detail: to })) })

/** The shell on a few pages, with a page link outside the sidebar. */
function mountPages() {
  return render(
    <AuthContext.Provider value={auth()}>
      <SystemInfoProvider>
        <MemoryRouter initialEntries={['/']}>
          <GoOnEvent />
          <Routes>
            <Route element={<AppShell />}>
              <Route index element={<><p>home page</p><Link to="/store">open the store</Link><input aria-label="search" /></>} />
              <Route path="apps" element={<p>installed page</p>} />
              <Route path="store" element={<p>store page</p>} />
            </Route>
          </Routes>
        </MemoryRouter>
      </SystemInfoProvider>
    </AuthContext.Provider>,
  )
}

const nav = () => document.querySelector('.app')?.getAttribute('data-nav')

describe('the sidebar on a narrow viewport', () => {
  test('starts as the rail even when the expanded sidebar was saved, and keeps the saved choice', () => {
    stubViewport(true)
    localStorage.setItem('cs.nav', 'full')
    mountPages()
    expect(nav()).toBe('rail')
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute('aria-expanded', 'false')
    expect(localStorage.getItem('cs.nav')).toBe('full')
  })

  test('opening and closing the drawer never overwrites the saved desktop choice', async () => {
    const viewport = stubViewport(true)
    localStorage.setItem('cs.nav', 'full')
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    expect(nav()).toBe('full')
    await userEvent.click(screen.getByRole('button', { name: 'Collapse sidebar' }))
    expect(nav()).toBe('rail')
    expect(localStorage.getItem('cs.nav')).toBe('full')

    // Back on a wide viewport the saved choice applies again.
    viewport.resize(false)
    expect(nav()).toBe('full')
  })

  test('a narrow window never writes a choice of its own', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    await userEvent.keyboard('{Escape}')
    expect(localStorage.getItem('cs.nav')).toBeNull()

    localStorage.setItem('cs.nav', 'rail')
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    await userEvent.click(screen.getByRole('button', { name: 'Collapse sidebar' }))
    expect(localStorage.getItem('cs.nav')).toBe('rail')
  })

  test('Escape closes the drawer and returns focus to the toggle', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    expect(nav()).toBe('full')
    screen.getByRole('link', { name: 'Store' }).focus()
    await userEvent.keyboard('{Escape}')
    expect(nav()).toBe('rail')
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveFocus()
  })

  test('Escape with focus in the page closes the drawer and leaves focus there', async () => {
    stubViewport(true)
    mountPages()
    const search = screen.getByRole('textbox', { name: 'search' })
    search.focus()
    // A pointer click that does not move focus (as some browsers do for buttons) opens it with focus in the page.
    fireEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    expect(nav()).toBe('full')
    await userEvent.keyboard('{Escape}')
    expect(nav()).toBe('rail')
    expect(search).toHaveFocus()
  })

  test('following a sidebar link closes the drawer', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    await userEvent.click(screen.getByRole('link', { name: 'Installed' }))
    expect(screen.getByText('installed page')).toBeInTheDocument()
    expect(nav()).toBe('rail')
  })

  test('a click on the link to the page already shown still closes the drawer', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    await userEvent.click(screen.getByRole('link', { name: 'Dashboard' }))
    expect(nav()).toBe('rail')
  })

  test('a route change from outside the sidebar closes the drawer, and coming back does not reopen it', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    goTo('/store')
    expect(screen.getByText('store page')).toBeInTheDocument()
    expect(nav()).toBe('rail')
    goTo('/')
    expect(screen.getByText('home page')).toBeInTheDocument()
    expect(nav()).toBe('rail')
  })

  test('a route change that only rewrites the query string keeps the drawer open', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    goTo('/?tab=two')
    expect(nav()).toBe('full')
  })

  test('focus moving into the page closes the drawer; focus moving within it does not', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    act(() => screen.getByRole('link', { name: 'Store' }).focus())
    expect(nav()).toBe('full')
    act(() => screen.getByRole('link', { name: 'open the store' }).focus())
    expect(nav()).toBe('rail')
    expect(screen.getByRole('link', { name: 'open the store' })).toHaveFocus()
  })

  test('a click outside the drawer closes it; a click inside does not', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    await userEvent.click(screen.getByRole('navigation', { name: 'StackHull main' }))
    expect(nav()).toBe('full')
    await userEvent.click(screen.getByText('home page'))
    expect(nav()).toBe('rail')
  })

  test('crossing the breakpoint closes the drawer, so narrowing again starts as the rail', async () => {
    const viewport = stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    viewport.resize(false)
    expect(nav()).toBe('full') // nothing saved: the wide default
    viewport.resize(true)
    expect(nav()).toBe('rail')
  })

  test('Escape that closes an open dialog leaves the drawer open', async () => {
    stubViewport(true)
    mountPages()
    await userEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }))
    const dialog = document.createElement('dialog')
    dialog.setAttribute('open', '')
    document.body.append(dialog)
    try {
      await userEvent.keyboard('{Escape}')
      expect(nav()).toBe('full')
    } finally {
      dialog.remove()
    }
  })
})

describe('the shell', () => {
  test('renders the Main navigation landmark, the page and the log-out control', () => {
    mount()
    const nav = screen.getByRole('navigation', { name: 'StackHull main' })
    expect(within(nav).getAllByRole('link')).toHaveLength(NAV.length)
    expect(screen.getByText('home page')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument()
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'full')
  })

  test('log out hands back to the auth context', async () => {
    const value = auth()
    renderShell(value)
    await userEvent.click(screen.getByRole('button', { name: 'Log out' }))
    expect(value.logout).toHaveBeenCalledTimes(1)
  })

  test('the rail toggle switches, persists and survives a remount', async () => {
    const first = mount()
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'full')
    await userEvent.click(screen.getByRole('button', { name: 'Collapse sidebar' }))
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'rail')
    expect(localStorage.getItem('cs.nav')).toBe('rail')
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute('aria-expanded', 'false')

    first.unmount()
    mount()
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'rail')
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toBeInTheDocument()
  })

  test('the theme switch sets data-theme on the root and persists', async () => {
    mount()
    expect(document.documentElement.dataset.theme).toBe('dark')
    await userEvent.click(screen.getByRole('button', { name: 'Switch theme' }))
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(localStorage.getItem('cs.theme')).toBe('light')
    await userEvent.click(screen.getByRole('button', { name: 'Switch theme' }))
    expect(document.documentElement.dataset.theme).toBe('dark')
  })

  test('a storage that throws on read still renders the defaults', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('storage blocked')
    })
    mount()
    expect(screen.getByRole('navigation', { name: 'StackHull main' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument()
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'full')
    expect(document.documentElement.dataset.theme).toBe('dark')
  })

  test('a storage that throws on write still toggles in memory', async () => {
    mount()
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('storage blocked')
    })
    await userEvent.click(screen.getByRole('button', { name: 'Collapse sidebar' }))
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'rail')
    await userEvent.click(screen.getByRole('button', { name: 'Switch theme' }))
    expect(document.documentElement.dataset.theme).toBe('light')
  })

  test('every shell control is reachable by keyboard, in a sensible order', async () => {
    mount()
    const order: string[] = []
    for (let i = 0; i < 40 && !order.includes('Log out'); i++) {
      await userEvent.tab()
      const el = document.activeElement as HTMLElement
      order.push(el.getAttribute('aria-label') ?? el.textContent ?? '')
    }
    // every control is reached, and the order runs sidebar → nav → topbar → user menu
    expect(order).toEqual(expect.arrayContaining(['Collapse sidebar', 'Dashboard', 'Jobs: 0 running', 'Recent events', 'Switch theme', 'Log out']))
    const at = (name: string) => order.indexOf(name)
    expect(at('Collapse sidebar')).toBe(0)
    expect(at('Dashboard')).toBeGreaterThan(at('Collapse sidebar'))
    expect(at('Jobs: 0 running')).toBeGreaterThan(at('Dashboard'))
    expect(at('Recent events')).toBeGreaterThan(at('Jobs: 0 running'))
    expect(at('Switch theme')).toBeGreaterThan(at('Recent events'))
    expect(at('Log out')).toBeGreaterThan(at('Switch theme'))
  })

  test('a saved expanded sidebar applies on a wide viewport', () => {
    stubViewport(false)
    localStorage.setItem('cs.nav', 'full')
    mount()
    expect(document.querySelector('.app')).toHaveAttribute('data-nav', 'full')
  })

  // the shell owns the one attention poller; the sidebar badge is its first reader.
  test('the shell asks for the attention list once and shows the badge on the Needs attention link', async () => {
    const f = stubFetch({ 'GET /api/system/attention': res(attentionDoc([...manyItems(2, 'critical'), ...manyItems(3, 'info')])) })
    mount()
    expect(await screen.findByRole('link', { name: 'Needs attention, 2 need attention' })).toHaveAttribute('href', '/attention')
    expect(f.mock.calls.filter((c) => c[0] === '/api/system/attention')).toHaveLength(1)
  })
})
