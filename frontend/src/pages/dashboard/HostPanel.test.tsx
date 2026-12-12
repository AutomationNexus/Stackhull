/* host figures from the page's poller and the system facts from the shell's one poller: a readable
   host is tiles and meters, an unreadable one is a status line (never a row of zeroes), and a failed poll keeps
   the last figures beside its alert. */
import { render, screen, within } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import type { HostStatsState } from '../../hooks/useHostStats'
import type { SystemInfoState } from '../../hooks/useSystemInfo'
import { HostPanel } from './HostPanel'

const stats = (over: Partial<HostStatsState> = {}): HostStatsState => ({
  history: { cpu: [1], memory: [2], disks: { root: [3] } }, ...over,
})
const host = {
  available: true, cpu_percent: 12.34, cpu_count: 8,
  memory: { percent: 50, used: 1024, total: 2048 },
  disks: [{ name: 'root', percent: 91, used: 1024, total: 2048, path: '/' }],
}
const info = (data?: unknown, error?: string) => ({ data, error } as unknown as SystemInfoState)

test('a readable host is tiles, meters and the four facts an operator quotes', () => {
  render(<HostPanel
    stats={stats({ data: { age_seconds: 12, host } as unknown as Schemas['SystemStats'] })}
    info={info({
      version: '1.2.3', state_dir: '/var/lib/cs',
      network: { exists: false, name: 'hullnet' },
      listeners: { loopback: '127.0.0.1:80', bridge: '172.30.0.1:80', bridge_up: false },
    })} />)
  const panel = screen.getByRole('region', { name: 'Host' })
  expect(panel).toHaveTextContent('sampled 12 s ago')
  expect(screen.getByText('12.3%')).toBeInTheDocument()
  expect(screen.getByText('8 cores')).toBeInTheDocument()
  expect(screen.getByText('50.0%')).toBeInTheDocument()
  expect(screen.getByText('1.0 KiB of 2.0 KiB')).toBeInTheDocument()
  expect(screen.getByText('91.0%')).toBeInTheDocument()
  expect(screen.getByText('1.0 KiB of 2.0 KiB · /')).toBeInTheDocument()
  expect(screen.getByRole('meter', { name: 'CPU use' })).toHaveAttribute('aria-valuenow', '12.34')
  expect(screen.getByRole('meter', { name: 'Disk root' })).toHaveAttribute('data-tone', 'fail')
  const facts = screen.getByLabelText('System facts')
  expect(within(facts).getByText('1.2.3')).toBeInTheDocument()
  expect(within(facts).getByText('/var/lib/cs')).toBeInTheDocument()
  expect(within(facts).getByText('hullnet (missing)')).toBeInTheDocument()
  expect(within(facts).getByText('127.0.0.1:80, 172.30.0.1:80 (down)')).toBeInTheDocument()
})

test('an unreadable host is a status line, not zeroes', () => {
  render(<HostPanel
    stats={stats({ data: { age_seconds: null, host: { available: false } } as unknown as Schemas['SystemStats'] })}
    info={info(undefined, 'info down')} />)
  expect(screen.getByRole('status')).toHaveTextContent('this manager is not running on Linux, or /proc cannot be read')
  expect(screen.queryByText('8 cores')).toBeNull()
  expect(within(screen.getByLabelText('System facts')).getByText('info down')).toBeInTheDocument()
})

test('a failed poll keeps the panel as a busy shell on the first try and an alert after one', () => {
  const { rerender } = render(<HostPanel stats={stats()} info={info()} />)
  expect(screen.getByRole('region', { name: 'Host' })).toHaveAttribute('aria-busy', 'true')
  rerender(<HostPanel stats={stats({ error: 'stats down' })} info={info()} />)
  expect(screen.getByRole('alert')).toHaveTextContent('stats down')
  expect(screen.getByRole('region', { name: 'Host' })).not.toHaveAttribute('aria-busy')
})
