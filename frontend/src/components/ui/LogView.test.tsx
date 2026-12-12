import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { LogView } from './LogView'
import type { LogEntry } from '../../hooks/useLogStream'

const ESC = '\u001b'
const entry = (id: number, text: string, extra: Partial<LogEntry> = {}): LogEntry => ({ id, text, stream: 'stdout', ...extra })

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  delete (globalThis as { __logRowRender?: (id: number) => void }).__logRowRender
})

test('is a labelled log with one line per entry and its stream', () => {
  const { container } = render(
    <LogView label="Install log" lines={[
      { text: 'pulling image' },
      { text: 'pull failed', stream: 'stderr', meta: 'exit 1' },
    ]} />,
  )
  expect(screen.getByRole('log', { name: 'Install log' })).toBeInTheDocument()
  expect(screen.getByText(/pull failed/)).toBeInTheDocument()
  expect(container.querySelectorAll('[data-stream="stderr"]')).toHaveLength(1)
  expect(screen.getByText('(exit 1)')).toBeInTheDocument()
})

test('shows a muted line when empty', () => {
  const { container } = render(<LogView lines={[]} />)
  expect(container.querySelector('.log-empty')).toHaveTextContent('No output yet.')
})

test('the pane is focusable: tabIndex 0, role log, a label and aria-live off', () => {
  render(<LogView label="Log of main" lines={[entry(0, 'x')]} />)
  const log = screen.getByRole('log', { name: 'Log of main' })
  expect(log).toHaveAttribute('tabindex', '0')
  expect(log).toHaveAttribute('aria-live', 'off')
})

test('the controls toolbar has its own name and does not shadow the log label', () => {
  render(<LogView label="Log of main" lines={[entry(0, 'x')]} search />)
  expect(screen.getByRole('toolbar', { name: 'Controls for Log of main' })).toBeInTheDocument()
  // Selectors like e2e's getByLabel(/^Log of /) must resolve to the log content region only.
  expect(screen.getAllByLabelText(/^Log of /)).toHaveLength(1)
})

test('one new line does not re-render old blocks', () => {
  const seen: number[] = []
  ;(globalThis as { __logRowRender?: (id: number) => void }).__logRowRender = (id) => seen.push(id)
  const lines = Array.from({ length: 1000 }, (_, i) => entry(i, `r${i}`))
  const { rerender } = render(<LogView lines={lines} />)
  seen.length = 0
  rerender(<LogView lines={[...lines, entry(1000, 'new')]} />)
  expect(seen.filter((id) => id < 1000)).toEqual([])
  expect(seen).toContain(1000)
})

test('surviving rows keep their DOM nodes when the cap drops the oldest lines', () => {
  const all = Array.from({ length: 2500 }, (_, i) => entry(i, `r${i}`))
  const { rerender, container } = render(<LogView lines={all} />)
  const node600 = container.querySelector('[data-log-id="600"]')
  expect(node600).not.toBeNull()
  // The reader drops the oldest 500; the surviving full blocks are untouched.
  rerender(<LogView lines={all.slice(500)} />)
  const box = screen.getByRole('log')
  expect(box.querySelectorAll('.log-row')).toHaveLength(2000)
  expect(box.querySelector('[data-log-id="600"]')).toBe(node600)
})

test('follow: new lines scroll to the bottom until scrolled up, then Jump to latest restores it', () => {
  const { rerender } = render(<LogView lines={[entry(0, 'a')]} />)
  const box = screen.getByRole('log')
  Object.defineProperty(box, 'scrollHeight', { configurable: true, value: 1000 })
  Object.defineProperty(box, 'clientHeight', { configurable: true, value: 100 })
  rerender(<LogView lines={[entry(0, 'a'), entry(1, 'b')]} />)
  expect(box.scrollTop).toBe(1000) // followed the appended line

  box.scrollTop = 0
  fireEvent.scroll(box)
  expect(screen.getByRole('button', { name: 'Jump to latest' })).toBeInTheDocument()
  rerender(<LogView lines={[entry(0, 'a'), entry(1, 'b'), entry(2, 'c')]} />)
  expect(box.scrollTop).toBe(0) // scrolled up: new lines do not move it

  fireEvent.click(screen.getByRole('button', { name: 'Jump to latest' }))
  expect(box.scrollTop).toBe(1000)
  expect(screen.queryByRole('button', { name: 'Jump to latest' })).toBeNull()
})

test('search counts, wraps next/previous, marks matches with <mark> and searches stripped text', async () => {
  const lines = [
    entry(0, 'error one'),
    entry(1, 'ERROR two'),
    entry(2, 'plain'),
    entry(3, `${ESC}[31merror three`),
  ]
  const { container } = render(<LogView lines={lines} />)
  const input = screen.getByLabelText('Search')
  await userEvent.type(input, 'error')
  expect(container.querySelector('.log-count')).toHaveTextContent('1 of 3')
  expect(container.querySelectorAll('mark')).toHaveLength(3)
  expect(container.querySelector('[data-current="true"]')).not.toBeNull()

  await userEvent.click(screen.getByRole('button', { name: 'Next' }))
  expect(container.querySelector('.log-count')).toHaveTextContent('2 of 3')
  await userEvent.click(screen.getByRole('button', { name: 'Next' }))
  expect(container.querySelector('.log-count')).toHaveTextContent('3 of 3')
  await userEvent.click(screen.getByRole('button', { name: 'Next' }))
  expect(container.querySelector('.log-count')).toHaveTextContent('1 of 3') // wraps
  await userEvent.click(screen.getByRole('button', { name: 'Previous' }))
  expect(container.querySelector('.log-count')).toHaveTextContent('3 of 3') // wraps back

  // Enter / Shift+Enter step as Next / Previous.
  fireEvent.keyDown(input, { key: 'Enter' })
  expect(container.querySelector('.log-count')).toHaveTextContent('1 of 3')
  fireEvent.keyDown(input, { key: 'Enter', shiftKey: true })
  expect(container.querySelector('.log-count')).toHaveTextContent('3 of 3')

  fireEvent.change(input, { target: { value: 'x'.repeat(300) } })
  expect((input as HTMLInputElement).value).toHaveLength(200) // truncated
})

test('a regex-special query is literal', async () => {
  const { container } = render(<LogView lines={[entry(0, 'a.*b'), entry(1, 'axb')]} />)
  await userEvent.type(screen.getByLabelText('Search'), '.*')
  expect(container.querySelector('.log-count')).toHaveTextContent('1 of 1')
  expect(container.querySelectorAll('mark')).toHaveLength(1)
  expect(container.querySelector('mark')?.textContent).toBe('.*')
})

test('ANSI colour renders as spans and markup stays text (never innerHTML)', () => {
  const { container } = render(<LogView lines={[
    entry(0, `${ESC}[31mred${ESC}[0m ${ESC}[1mbold${ESC}[0m`),
    entry(1, '<img onerror=x>'),
  ]} />)
  expect(container.querySelector('.ansi-fg-1')).toHaveTextContent('red')
  expect(container.querySelector('.ansi-bold')).toHaveTextContent('bold')
  expect(container.querySelector('img')).toBeNull()
  expect(screen.getByText('<img onerror=x>')).toBeInTheDocument()
})

test('download uses a blob URL and an <a download>, revokes it, and never fetches', async () => {
  const create = vi.fn<(blob: Blob) => string>(() => 'blob:test')
  const revoke = vi.fn()
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: create })
  Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: revoke })
  const downloads: { name: string | null; href: string | null }[] = []
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {
    const anchor = document.querySelector('a[download]')
    downloads.push({ name: anchor?.getAttribute('download') ?? null, href: anchor?.getAttribute('href') ?? null })
  })
  const fetched = vi.fn()
  vi.stubGlobal('fetch', fetched)

  render(<LogView lines={[entry(0, `${ESC}[31mred`), entry(1, 'plain')]} downloadName="app-x-20261204T010203Z.log" />)
  expect(screen.getByText('Downloads the lines loaded here, not the whole log.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Download' }))

  expect(create).toHaveBeenCalledOnce()
  const blob = create.mock.calls[0][0] as Blob
  const saved = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(reader.error)
    reader.readAsText(blob)
  })
  expect(saved).toBe('red\nplain\n')
  expect(downloads).toEqual([{ name: 'app-x-20261204T010203Z.log', href: 'blob:test' }])
  expect(fetched).not.toHaveBeenCalled()
  await new Promise((r) => setTimeout(r, 0))
  expect(revoke).toHaveBeenCalledWith('blob:test')
})

test('wrap defaults on and the toggle flips the class', async () => {
  render(<LogView lines={[entry(0, 'x')]} />)
  const log = screen.getByRole('log')
  expect(log).toHaveClass('log-wrap')
  expect(screen.getByLabelText('Wrap lines')).toBeChecked()
  await userEvent.click(screen.getByLabelText('Wrap lines'))
  expect(log).toHaveClass('log-nowrap')
})

test('says how many earlier lines were hidden', () => {
  render(<LogView lines={[entry(0, 'x')]} dropped={12} />)
  expect(screen.getByRole('status')).toHaveTextContent('12 earlier lines hidden')
})

// a line that carries a journal timestamp shows it in local time, with its level in the title.
const localClock = (iso: string) => {
  const d = new Date(iso)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

test('a line with ts renders a time prefix in local HH:MM:SS, and priority 3 names the level in the title', () => {
  const iso = '2026-12-05T10:20:30.123456+00:00'
  const { container } = render(<LogView lines={[entry(0, 'disk failed', { ts: iso, priority: 3 })]} />)
  const time = container.querySelector('time.log-ts')
  expect(time).not.toBeNull()
  expect(time).toHaveAttribute('datetime', iso)
  expect(time).toHaveTextContent(/^\d{2}:\d{2}:\d{2}$/)
  expect(time?.textContent).toBe(localClock(iso))
  expect(time).toHaveAttribute('title', 'err')
  const row = container.querySelector('.log-row')
  expect(row).toHaveClass('log-p3')
  expect(row).toHaveAttribute('data-priority', '3')
})

test('priorities 0-4 get a class and a level name; 5-7 get a level name only', () => {
  const ts = '2026-12-05T10:20:30+00:00'
  const names = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']
  const { container } = render(<LogView lines={names.map((_, i) => entry(i, `p${i}`, { ts, priority: i }))} />)
  const rows = [...container.querySelectorAll('.log-row')]
  names.forEach((name, i) => {
    expect(rows[i].querySelector('time')).toHaveAttribute('title', name)
    expect(rows[i].classList.contains(`log-p${i}`)).toBe(i <= 4)
    expect(rows[i].hasAttribute('data-priority')).toBe(i <= 4)
  })
})

test('a line without ts renders no <time>, no priority class and no title, as before', () => {
  const { container } = render(<LogView lines={[entry(0, 'plain'), { text: 'legacy' }]} />)
  expect(container.querySelector('time')).toBeNull()
  expect(container.querySelector('[class*="log-p"]')).toBeNull()
  expect(container.querySelector('[data-priority]')).toBeNull()
})

test('an invalid ts renders --:--:-- and never throws', () => {
  const { container } = render(<LogView lines={[entry(0, 'x', { ts: 'not a date' })]} />)
  expect(container.querySelector('time.log-ts')).toHaveTextContent('--:--:--')
  expect(container.querySelector('time')).not.toHaveAttribute('title')
})

test('ts and priority pass through the legacy LogLine shape too', () => {
  const { container } = render(<LogView lines={[{ text: 'warned', ts: '2026-12-05T10:20:30+00:00', priority: 4 }]} />)
  expect(container.querySelector('.log-row')).toHaveClass('log-p4')
  expect(container.querySelector('time')).toHaveAttribute('title', 'warning')
})
