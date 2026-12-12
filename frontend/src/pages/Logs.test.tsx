/* The /logs page: the daemon journal and any installed app's containers in one explorer. The stream is
   one EventSource per control key, so every assertion reads the fake's URL and its close() calls. */
import { act, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../api/client'
import { FakeEventSource, res, stubEventSource, stubFetch, stubFrames } from '../test/helpers'
import { renderAt } from '../test/render'
import { Logs } from './Logs'

const DAEMON = '/api/system/logs?source=daemon'

let ES: ReturnType<typeof stubEventSource>
let frames: ReturnType<typeof stubFrames>
beforeEach(() => {
  ES = stubEventSource()
  frames = stubFrames()
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const apps = (...ids: string[]) => ({
  apps: ids.map((id) => ({ id, name: id[0].toUpperCase() + id.slice(1), installed: true })),
}) as unknown as Schemas['AppList']
const detail = (id: string, ...names: string[]) => ({
  id, name: id, containers: names.map((name) => ({ name, state: 'running' })),
}) as Schemas['AppDetail']

/** Two installed apps; sonarr has a sidecar, qbittorrent has one container. */
const backend = () => stubFetch({
  'GET /api/apps?installed=true': res(apps('sonarr', 'qbittorrent')),
  'GET /api/apps/sonarr': res(detail('sonarr', 'cs-sonarr', 'cs-sonarr-db')),
  'GET /api/apps/qbittorrent': res(detail('qbittorrent', 'cs-qbittorrent')),
})

const last = () => ES.instances[ES.instances.length - 1]
const emit = (es: FakeEventSource, ...evs: unknown[]) => act(() => { evs.forEach((e) => es.emit(e)) })
const log = (line: string, extra: Record<string, unknown> = {}) => ({ type: 'log', stream: 'daemon', line, truncated: false, ...extra })
const flush = () => frames.run()

/** Let the fetch, json and state updates of the apps list settle inside act. */
async function settle() {
  await act(async () => {
    for (let i = 0; i < 8; i++) await Promise.resolve()
  })
}

async function mount() {
  const fetched = backend()
  renderAt(<Logs />, '/logs')
  await settle()
  return fetched
}

/** Record the file name of every `<a download>` click; jsdom has no blob URLs, so give it two inert ones. */
function captureDownloads(): (string | null)[] {
  const names: (string | null)[] = []
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: () => 'blob:t' })
  Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: () => undefined })
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.getAttribute('download'))
  })
  return names
}

async function openApps() {
  await userEvent.click(screen.getByRole('button', { name: 'App' }))
  await settle()
}

test('opens the daemon journal by default, with the app tab controls and a heading', async () => {
  await mount()
  expect(screen.getByRole('heading', { level: 1, name: 'Logs' })).toBeInTheDocument()
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true`)
  expect(ES.instances).toHaveLength(1)
  expect(screen.getByRole('toolbar', { name: 'Log controls' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Daemon' })).toHaveAttribute('aria-pressed', 'true')
  expect(screen.getByRole('button', { name: 'App' })).toHaveAttribute('aria-pressed', 'false')
  expect(screen.getByLabelText('Tail')).toHaveValue('200')
  expect(screen.getByLabelText('Since')).toHaveValue('')
  expect(screen.getByRole('log', { name: 'Log of daemon' })).toBeInTheDocument()
  expect(screen.queryByLabelText('App')).toBeNull() // no app picker for the daemon
})

test('the daemon stream shows the journal time as a prefix and marks an error line', async () => {
  await mount()
  await emit(last(), log('started', { ts: '2026-12-05T10:20:30.000000+00:00', priority: 6 }),
    log('disk failed', { ts: '2026-12-05T10:20:31.000000+00:00', priority: 3 }))
  flush()
  const box = screen.getByRole('log', { name: 'Log of daemon' })
  expect(box.querySelectorAll('time.log-ts')).toHaveLength(2)
  expect(screen.getByText('disk failed').closest('.log-row')).toHaveClass('log-p3')
  expect(screen.getByText('started').closest('.log-row')).not.toHaveClass('log-p3')
})

test('choosing a Since window adds &since= and restarts the stream from an empty log', async () => {
  await mount()
  const first = last()
  await emit(first, log('old line'))
  flush()
  expect(screen.getByText('old line')).toBeInTheDocument()
  await userEvent.selectOptions(screen.getByLabelText('Since'), '3600')
  expect(first.close).toHaveBeenCalled()
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true&since=3600`)
  expect(ES.instances).toHaveLength(2)
  expect(screen.queryByText('old line')).not.toBeInTheDocument()
  await userEvent.selectOptions(screen.getByLabelText('Since'), '')
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true`) // Off drops the parameter again
})

test('the Since list is Off, 15 min, 1 h, 6 h and 24 h', async () => {
  await mount()
  const options = within(screen.getByLabelText('Since')).getAllByRole('option')
  expect(options.map((o) => [o.getAttribute('value'), o.textContent])).toEqual([
    ['', 'Off'], ['900', '15 min'], ['3600', '1 h'], ['21600', '6 h'], ['86400', '24 h'],
  ])
})

test('the Tail choice restarts the stream', async () => {
  await mount()
  await userEvent.selectOptions(screen.getByLabelText('Tail'), '1000')
  expect(last().url).toBe(`${DAEMON}&tail=1000&follow=true`)
  expect(ES.instances).toHaveLength(2)
})

test('the server filter commits on Enter, is percent-encoded, and an empty value omits it', async () => {
  await mount()
  const input = screen.getByLabelText('Server filter')
  expect(input).toHaveAttribute('maxlength', '200')
  await userEvent.type(input, 'a&b c#1')
  expect(ES.instances).toHaveLength(1) // typing alone never restarts the stream
  await userEvent.keyboard('{Enter}')
  const first = ES.instances[0]
  expect(first.close).toHaveBeenCalled()
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true&grep=a%26b%20c%231`)
  expect(ES.instances).toHaveLength(2)

  await userEvent.clear(input)
  await userEvent.keyboard('{Enter}')
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true`)
  expect(last().url).not.toContain('grep')
  expect(ES.instances).toHaveLength(3)
})

test('the server filter also commits on blur, and committing the same value again opens nothing', async () => {
  await mount()
  const input = screen.getByLabelText('Server filter')
  await userEvent.type(input, 'warn')
  await userEvent.tab() // blur
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true&grep=warn`)
  expect(ES.instances).toHaveLength(2)
  await userEvent.click(input)
  await userEvent.keyboard('{Enter}') // unchanged
  expect(ES.instances).toHaveLength(2)
  expect(screen.getByText(/never logged/)).toBeInTheDocument() // the help text says so
})

test('the filter text is never written to the page or the console', async () => {
  const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}))
  await mount()
  await userEvent.type(screen.getByLabelText('Server filter'), 'topsecretneedle{Enter}')
  await emit(last(), log('a line'), { type: 'error', message: 'the daemon log is not available on this host' })
  flush()
  expect(document.body.textContent).not.toContain('topsecretneedle') // an input's value is not text content
  expect(screen.getByRole('alert')).not.toHaveTextContent('topsecretneedle')
  for (const spy of spies) expect(JSON.stringify(spy.mock.calls)).not.toContain('topsecretneedle')
})

test('Source App shows the app picker, preselects the first installed app and streams its main container', async () => {
  const fetched = await mount()
  await openApps()
  expect(fetched).toHaveBeenCalledWith('/api/apps?installed=true', expect.anything())
  expect(screen.getByRole('button', { name: 'App' })).toHaveAttribute('aria-pressed', 'true')
  const picker = screen.getByLabelText('App')
  expect(picker).toHaveValue('sonarr')
  expect(within(picker).getAllByRole('option').map((o) => o.textContent)).toEqual(['Sonarr', 'Qbittorrent'])
  expect(last().url).toBe('/api/apps/sonarr/logs?container=main&tail=200&follow=true')
  expect(ES.instances[0].close).toHaveBeenCalled() // the daemon stream is gone
  expect(screen.getByRole('log', { name: 'Log of main' })).toBeInTheDocument()
})

test('a second container shows in the picker and picking it restarts the stream on that container', async () => {
  await mount()
  await openApps()
  const containers = await screen.findByLabelText('Container')
  expect(within(containers).getAllByRole('option').map((o) => o.getAttribute('value'))).toEqual(['main', 'db'])
  await userEvent.selectOptions(containers, 'db')
  expect(last().url).toBe('/api/apps/sonarr/logs?container=db&tail=200&follow=true')
  expect(screen.getByRole('log', { name: 'Log of db' })).toBeInTheDocument()
})

test('an app with one container shows no container picker; switching app resets the container to main', async () => {
  await mount()
  await openApps()
  await userEvent.selectOptions(await screen.findByLabelText('Container'), 'db')
  await userEvent.selectOptions(screen.getByLabelText('App'), 'qbittorrent')
  await settle()
  expect(last().url).toBe('/api/apps/qbittorrent/logs?container=main&tail=200&follow=true')
  expect(screen.queryByLabelText('Container')).toBeNull()
})

test('the chosen container survives a trip through Daemon: the picker and the stream both keep it, and main never opens', async () => {
  await mount()
  await openApps()
  await userEvent.selectOptions(await screen.findByLabelText('Container'), 'db')
  expect(last().url).toBe('/api/apps/sonarr/logs?container=db&tail=200&follow=true')

  await userEvent.click(screen.getByRole('button', { name: 'Daemon' }))
  await userEvent.click(screen.getByRole('button', { name: 'App' }))
  await settle()

  expect(screen.getByLabelText('Container')).toHaveValue('db')
  expect(screen.getByRole('log', { name: 'Log of db' })).toBeInTheDocument()
  expect(ES.instances.map((e) => e.url)).toEqual([
    `${DAEMON}&tail=200&follow=true`,
    '/api/apps/sonarr/logs?container=main&tail=200&follow=true',
    '/api/apps/sonarr/logs?container=db&tail=200&follow=true',
    `${DAEMON}&tail=200&follow=true`,
    '/api/apps/sonarr/logs?container=db&tail=200&follow=true', // straight back on db: no stream opened on main
  ])
  expect(ES.instances.slice(0, -1).every((e) => e.close.mock.calls.length >= 1)).toBe(true) // only the last is open
})

test('the app stream waits for the app detail, and opens on the first container when there is no main', async () => {
  let release: (value: ReturnType<typeof res>) => void = () => undefined
  const pending = new Promise<ReturnType<typeof res>>((resolve) => { release = resolve })
  const answer = stubFetch({ 'GET /api/apps?installed=true': res(apps('wizarr')) })
  // The detail is held back until the test lets it go; everything else answers as stubbed.
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) =>
    path === '/api/apps/wizarr' ? pending : answer(path, init)))
  renderAt(<Logs />, '/logs')
  await settle()
  await userEvent.click(screen.getByRole('button', { name: 'App' }))
  await settle()
  expect(screen.getByText('Loading containers...')).toBeInTheDocument()
  expect(ES.instances.map((e) => e.url)).toEqual([`${DAEMON}&tail=200&follow=true`]) // nothing opened on a guessed main

  await act(async () => { release(res(detail('wizarr', 'cs-wizarr-web', 'cs-wizarr-worker'))) })
  await settle()
  expect(screen.getByLabelText('Container')).toHaveValue('web') // the picker and the stream agree
  expect(ES.instances.map((e) => e.url)).toEqual([
    `${DAEMON}&tail=200&follow=true`,
    '/api/apps/wizarr/logs?container=web&tail=200&follow=true', // the only app stream ever opened
  ])
  expect(screen.getByRole('log', { name: 'Log of web' })).toBeInTheDocument()
})

test('an app whose detail cannot be read still streams its main container', async () => {
  stubFetch({
    'GET /api/apps?installed=true': res(apps('sonarr')),
    'GET /api/apps/sonarr': res({ code: 'internal', message: 'boom' }, 500),
  })
  renderAt(<Logs />, '/logs')
  await settle()
  await userEvent.click(screen.getByRole('button', { name: 'App' }))
  await settle()
  expect(last().url).toBe('/api/apps/sonarr/logs?container=main&tail=200&follow=true')
  expect(screen.queryByLabelText('Container')).toBeNull()
})

test('since and the filter apply to an app stream and keep the encoded container', async () => {
  await mount()
  await openApps()
  await userEvent.selectOptions(screen.getByLabelText('Since'), '900')
  await userEvent.type(screen.getByLabelText('Server filter'), 'x y{Enter}')
  expect(last().url).toBe('/api/apps/sonarr/logs?container=main&tail=200&follow=true&since=900&grep=x%20y')
})

test('with no installed app the App source says so and opens no stream', async () => {
  stubFetch({ 'GET /api/apps?installed=true': res(apps()) })
  renderAt(<Logs />, '/logs')
  await settle()
  await userEvent.click(screen.getByRole('button', { name: 'App' }))
  await settle()
  expect(screen.getByText(/No app is installed/)).toBeInTheDocument()
  expect(screen.queryByRole('log')).toBeNull()
  const urls = ES.instances.map((e) => e.url)
  expect(urls).toEqual([`${DAEMON}&tail=200&follow=true`]) // only the daemon stream ever opened
})

test('switching back to Daemon reopens the journal and closes the app stream', async () => {
  await mount()
  await openApps()
  const appStream = last()
  await userEvent.click(screen.getByRole('button', { name: 'Daemon' }))
  expect(appStream.close).toHaveBeenCalled()
  expect(last().url).toBe(`${DAEMON}&tail=200&follow=true`)
  expect(screen.queryByLabelText('App')).toBeNull()
})

test('pause holds new lines and resume shows them in order', async () => {
  await mount()
  const es = last()
  await emit(es, log('one'))
  flush()
  await userEvent.click(screen.getByRole('button', { name: 'Pause' }))
  expect(screen.getByRole('button', { name: 'Resume' })).toHaveAttribute('aria-pressed', 'true')
  await emit(es, log('two'), log('three'))
  flush()
  expect(screen.queryByText('two')).not.toBeInTheDocument()
  expect(es.close).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Resume' }))
  expect(screen.getByRole('log', { name: 'Log of daemon' }).textContent).toContain('onetwothree')
})

test('the daemon error frame is an alert, the stream stops, and Download is offered with the daemon file name', async () => {
  await mount()
  const es = last()
  await emit(es, { type: 'error', message: 'the daemon log is not available on this host' })
  expect(screen.getByRole('alert')).toHaveTextContent('the daemon log is not available on this host')
  expect(es.close).toHaveBeenCalled()
  expect(ES.instances).toHaveLength(1) // no retry
  expect(screen.getByText('No output.')).toBeInTheDocument()

  const names = captureDownloads()
  await userEvent.click(screen.getByRole('button', { name: 'Download' }))
  expect(names).toHaveLength(1)
  expect(names[0]).toMatch(/^daemon-\d{8}T\d{6}Z\.log$/)
})

test('the download name carries the moment of the click, not of the last render', async () => {
  vi.useFakeTimers({ toFake: ['Date'] }) // only the clock: user-event and the fetch chain keep real timers
  vi.setSystemTime(new Date('2026-12-05T10:00:00Z'))
  await mount()
  vi.setSystemTime(new Date('2026-12-05T10:05:09Z')) // the page sat open; nothing re-rendered since
  const names = captureDownloads()
  await userEvent.click(screen.getByRole('button', { name: 'Download' }))
  expect(names).toEqual(['daemon-20261205T100509Z.log'])
})

test('an app download is named <id>-<container>-<stamp>.log', async () => {
  await mount()
  await openApps()
  const names = captureDownloads()
  await userEvent.click(screen.getByRole('button', { name: 'Download' }))
  expect(names[0]).toMatch(/^sonarr-main-\d{8}T\d{6}Z\.log$/)
})

test('an end frame says End of log. and the empty pane reads No output.', async () => {
  await mount()
  expect(screen.getByText('Waiting for output...')).toBeInTheDocument()
  await emit(last(), { type: 'end' })
  expect(screen.getByText('End of log.')).toBeInTheDocument()
  expect(screen.getByText('No output.')).toBeInTheDocument()
})

test('a refused stream asks the probe with the base URL only (no tail, since or filter) and does not retry', async () => {
  const fetched = stubFetch({
    'GET /api/apps?installed=true': res(apps('sonarr')),
    [`GET ${DAEMON}&tail=0&follow=false`]:
      res({ code: 'rate_limited', message: 'too many open log streams', detail: { limit: 8 } }, 429),
  })
  renderAt(<Logs />, '/logs')
  await settle()
  await userEvent.type(screen.getByLabelText('Server filter'), 'needle{Enter}')
  const es = last()
  es.readyState = 2
  await act(async () => { es.onerror?.() })
  expect(await screen.findByRole('alert')).toHaveTextContent('Too many log streams open (limit 8)')
  const probes = fetched.mock.calls.filter((c) => String(c[0]).includes('tail=0'))
  expect(probes.map((c) => c[0])).toEqual([`${DAEMON}&tail=0&follow=false`]) // no grep in the probe
  expect(ES.instances).toHaveLength(2)
})

test('closes the stream on unmount, and a control change never leaves an earlier one open', async () => {
  const fetched = backend()
  void fetched
  const { unmount } = renderAt(<Logs />, '/logs')
  await settle()
  await userEvent.selectOptions(screen.getByLabelText('Since'), '900')
  await userEvent.selectOptions(screen.getByLabelText('Tail'), '500')
  expect(ES.instances).toHaveLength(3)
  expect(ES.instances.slice(0, 2).every((e) => e.close.mock.calls.length >= 1)).toBe(true)
  unmount()
  expect(last().close).toHaveBeenCalled()
})

test('a dropped daemon stream says it is reconnecting, then reopens the same address', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  await mount()
  const first = last()
  act(() => { first.onerror?.() })
  expect(screen.getByRole('status')).toHaveTextContent('Connection lost. Reconnecting...')
  act(() => { vi.advanceTimersByTime(1000) })
  expect(ES.instances).toHaveLength(2)
  expect(last().url).toBe(first.url)
  await emit(last(), log('back'))
  flush()
  expect(screen.getByText('back')).toBeInTheDocument()
  expect(screen.queryByText('Connection lost. Reconnecting...')).not.toBeInTheDocument()
})
