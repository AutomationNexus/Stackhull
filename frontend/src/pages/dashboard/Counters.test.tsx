/* the counter row: each tile links to the page that answers it, its figures are words, a failed read
   is "—" with the reason, and the certificate tile carries the sooner one's level. */
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import type { SystemInfoState } from '../../hooks/useSystemInfo'
import { Counters } from './Counters'
import type { Query } from './query'

const q = <T,>(data?: T, error?: string): Query<T> => ({ data, error, reload: () => undefined })
const info = (data?: unknown, error?: string) => ({ data, error } as unknown as SystemInfoState)
const apps = (states: string[]) => q({ apps: states.map((state) => ({ state, installed: true })) } as unknown as Schemas['AppList'])

test('the counts, the pending update and the soonest certificate are words, each tile a link', () => {
  render(<MemoryRouter><Counters
    apps={apps(['running', 'running', 'stopped', 'partial'])}
    updates={q([
      { app: 'a', profile: 'safe', available_digest: 'sha256:a', held_digest: 'sha256:b' },
      { app: 'b', profile: 'safe', available_digest: null, held_digest: null },
      { app: 'c', profile: 'safe', available_digest: 'same', held_digest: 'same' },
    ] as unknown as Schemas['UpdateOut'][])}
    certs={q([{ name: 'example.com', status: 'active', days_left: 1, last_error: null }] as unknown as Schemas['CertOut'][])}
    info={info({ jobs_running: 2, jobs_interrupted: 1 })} /></MemoryRouter>)

  expect(screen.getByRole('link', { name: 'Apps' })).toHaveAttribute('href', '/apps')
  expect(screen.getAllByText('2 running')).toHaveLength(2) // the apps tile and the jobs tile both answer it
  expect(screen.getByText('1 stopped · 1 unhealthy')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Updates' })).toHaveAttribute('href', '/settings/updates')
  expect(screen.getByText('1 available')).toBeInTheDocument()
  expect(screen.getByText('3 apps checked')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Certificate' })).toHaveAttribute('href', '/settings/domain')
  expect(screen.getByText('1 day left')).toBeInTheDocument()
  expect(screen.getByText('example.com')).toBeInTheDocument()
  expect(screen.getByText('active')).toBeInTheDocument()
  expect(screen.getByText('1 interrupted')).toBeInTheDocument()
})

test('a failed read is an em dash with its reason, never a zero', () => {
  render(<MemoryRouter><Counters
    apps={q<Schemas['AppList']>(undefined, 'apps down')}
    updates={q<Schemas['UpdateOut'][]>(undefined, 'updates down')}
    certs={q<Schemas['CertOut'][]>(undefined, 'certs down')}
    info={info(undefined, 'system down')} /></MemoryRouter>)
  expect(screen.getByText('state unavailable')).toBeInTheDocument()
  expect(screen.getByText('check unavailable')).toBeInTheDocument()
  expect(screen.getByText('certs down')).toBeInTheDocument()
  expect(screen.getByText('system down')).toBeInTheDocument()
  expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(3)
})

test('no expiry, no certificate and no figures each read as themselves', () => {
  render(<MemoryRouter><Counters
    apps={q({ apps: [] } as unknown as Schemas['AppList'])}
    updates={q([] as Schemas['UpdateOut'][])}
    certs={q([{ name: 'old.example', status: 'active', days_left: null, last_error: null }] as unknown as Schemas['CertOut'][])}
    info={info(undefined)} /></MemoryRouter>)
  expect(screen.getByText('0 running')).toBeInTheDocument()
  expect(screen.getByText('No expiry known')).toBeInTheDocument()
  expect(screen.getByText('waiting for figures')).toBeInTheDocument()
})

test('a version offer counts as an available update, alone or beside a digest offer', () => {
  render(<MemoryRouter><Counters
    apps={apps([])}
    updates={q([
      { app: 'a', profile: 'safe', available_tag: 'v2.38.4', available_digest: null, held_digest: null, held_tag: null },
      { app: 'b', profile: 'safe', available_tag: 'v1.1', available_digest: 'sha256:a', held_digest: null, held_tag: null },
      { app: 'c', profile: 'safe', available_tag: null, available_digest: null, held_digest: null, held_tag: null },
    ] as unknown as Schemas['UpdateOut'][])}
    certs={q<Schemas['CertOut'][]>([])}
    info={info({ jobs_running: 0, jobs_interrupted: 0 })} /></MemoryRouter>)
  expect(screen.getByText('2 available')).toBeInTheDocument()
  expect(screen.getByText('3 apps checked')).toBeInTheDocument()
})

test('a missing app and a running app with an unhealthy container both show in the apps tile', () => {
  render(<MemoryRouter><Counters
    apps={q({ apps: [
      { state: 'absent', installed: true }, { state: 'absent', installed: false },
      { state: 'running', installed: true, unhealthy: true }, { state: 'running', installed: true, unhealthy: false },
    ] } as unknown as Schemas['AppList'])}
    updates={q([] as Schemas['UpdateOut'][])}
    certs={q<Schemas['CertOut'][]>([])}
    info={info({ jobs_running: 0, jobs_interrupted: 0 })} /></MemoryRouter>)
  expect(screen.getByText('0 stopped · 1 unhealthy · 1 missing')).toBeInTheDocument()
})

test('two containers of one app count as one available update', () => {
  render(<MemoryRouter><Counters
    apps={apps([])}
    updates={q([
      { app: 'bd', profile: 'safe', available_tag: 'v2', available_digest: null, held_digest: null, held_tag: null },
      { app: 'bd', profile: 'safe', available_tag: 'v2', available_digest: null, held_digest: null, held_tag: null },
    ] as unknown as Schemas['UpdateOut'][])}
    certs={q<Schemas['CertOut'][]>([])}
    info={info({ jobs_running: 0, jobs_interrupted: 0 })} /></MemoryRouter>)
  expect(screen.getByText('1 available')).toBeInTheDocument()
  expect(screen.getByText('1 app checked')).toBeInTheDocument()
})

test('a manual-profile offer is not counted as available', () => {
  render(<MemoryRouter><Counters
    apps={apps([])}
    updates={q([
      { app: 'a', profile: 'manual', available_tag: 'v2', available_digest: null, held_digest: null, held_tag: null },
    ] as unknown as Schemas['UpdateOut'][])}
    certs={q<Schemas['CertOut'][]>([])}
    info={info({ jobs_running: 0, jobs_interrupted: 0 })} /></MemoryRouter>)
  expect(screen.getByText('0 available')).toBeInTheDocument()
  expect(screen.getByText('1 app checked')).toBeInTheDocument()
})

test('a rolled-back digest is not counted as available', () => {
  render(<MemoryRouter><Counters
    apps={apps([])}
    updates={q([
      { app: 'a', profile: 'safe', available_digest: 'same', held_digest: 'same', available_tag: null, held_tag: null },
    ] as unknown as Schemas['UpdateOut'][])}
    certs={q<Schemas['CertOut'][]>([])}
    info={info({ jobs_running: 0, jobs_interrupted: 0 })} /></MemoryRouter>)
  expect(screen.getByText('0 available')).toBeInTheDocument()
})
