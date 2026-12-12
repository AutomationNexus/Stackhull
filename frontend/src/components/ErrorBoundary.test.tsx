import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { isChunkLoadError } from './chunkLoadError'
import { ErrorBoundary } from './ErrorBoundary'

function Boom(): never {
  throw new Error('render exploded')
}

const chromium = () => new TypeError('Failed to fetch dynamically imported module: http://127.0.0.1/assets/Storage-1a2b3c4d.js')
function StaleChunk(): never {
  throw chromium()
}

const reload = vi.fn()

beforeEach(() => {
  // React and the boundary both report through console.error; the test only wants the fallback.
  vi.spyOn(console, 'error').mockImplementation(() => {})
  reload.mockClear()
  vi.stubGlobal('location', { ...window.location, reload })
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const show = (ui: ReactNode) =>
  render(<MemoryRouter>{ui}</MemoryRouter>)

test('a throwing child renders the fallback with a visible id and the reload affordance', () => {
  show(<ErrorBoundary><Boom /></ErrorBoundary>)
  expect(screen.getByRole('heading', { name: 'This page hit an error' })).toBeInTheDocument()
  expect(screen.getByRole('alert')).toHaveTextContent('the rest of the panel still works')
  expect(screen.getByText('render exploded')).toBeInTheDocument()
  expect(screen.getByText(/Error id:/)).toBeInTheDocument()
  expect(screen.getByText(/^[0-9a-f]{8}$/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Back to the dashboard' })).toHaveAttribute('href', '/')
  // The error is logged once with the same id that is shown.
  expect(console.error).toHaveBeenCalledWith(expect.stringMatching(/^Error id: [0-9a-f-]{8}/), expect.any(Error), expect.anything())
})

test('the fallback replaces only its own subtree: content outside the boundary keeps rendering', () => {
  show(
    <>
      <p>the rest of the shell</p>
      <ErrorBoundary><Boom /></ErrorBoundary>
    </>,
  )
  expect(screen.getByText('the rest of the shell')).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'This page hit an error' })).toBeInTheDocument()
})

// a stale page chunk after a self-update gets a Reload prompt, not the crash panel.
test.each([
  ['Chromium', chromium()],
  ['Firefox', new TypeError('error loading dynamically imported module: http://127.0.0.1/assets/Storage-1a2b3c4d.js')],
  ['Safari', new TypeError('Importing a module script failed.')],
  ['webpack-style ChunkLoadError', Object.assign(new Error('Loading chunk 7 failed.'), { name: 'ChunkLoadError' })],
  // Vite checks a lazy chunk's stylesheet before its import(): the Shell tab (the one chunk with CSS) fails this way.
  ['Vite CSS preload', new Error('Unable to preload CSS for http://127.0.0.1/assets/Shell-1a2b3c4d.css')],
])('isChunkLoadError accepts the %s spelling', (_browser, error) => {
  expect(isChunkLoadError(error)).toBe(true)
})

test.each([
  ['an ordinary TypeError', new TypeError("Cannot read properties of undefined (reading 'map')")],
  ['a plain network failure', new TypeError('Failed to fetch')],
  ['a render error', new Error('render exploded')],
  ['null', null],
  ['undefined', undefined],
  ['a number', 42],
  ['an empty object', {}],
])('isChunkLoadError refuses %s', (_what, error) => {
  expect(isChunkLoadError(error)).toBe(false)
})

test('a stale chunk shows the Reload panel with no error id, no stack and no message dump', async () => {
  show(<ErrorBoundary><StaleChunk /></ErrorBoundary>)
  expect(screen.getByRole('heading', { name: 'This page could not be loaded.' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'This page hit an error' })).not.toBeInTheDocument()
  expect(screen.queryByText(/Error id:/)).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Copy' })).not.toBeInTheDocument()
  expect(screen.queryByText(/Failed to fetch dynamically/)).not.toBeInTheDocument()
  expect(screen.queryByText(/\bat \w+/)).not.toBeInTheDocument()
  // nothing reloads by itself; one click reloads once
  expect(reload).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }))
  expect(reload).toHaveBeenCalledTimes(1)
})

test('the Reload button is a native button the keyboard reaches and activates', async () => {
  show(<ErrorBoundary><StaleChunk /></ErrorBoundary>)
  await userEvent.tab()
  expect(screen.getByRole('button', { name: 'Reload' })).toHaveFocus()
  await userEvent.keyboard('{Enter}')
  expect(reload).toHaveBeenCalledTimes(1)
})

test('an ordinary render error still shows the id panel, not the Reload prompt', () => {
  show(<ErrorBoundary><Boom /></ErrorBoundary>)
  expect(screen.getByRole('heading', { name: 'This page hit an error' })).toBeInTheDocument()
  expect(screen.getByText(/Error id:/)).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'This page could not be loaded.' })).not.toBeInTheDocument()
})
