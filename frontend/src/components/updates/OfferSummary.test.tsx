import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { OfferSummary } from './OfferSummary'
import { hasSummary } from './versions'

const row = (over: Partial<Schemas['UpdateOut']> = {}) => ({
  app: 'sonarr', container: 'main', current_tag: '4.0.1', available_tag: '4.0.2', available_version: '4.0.2', bump: 'patch',
  blocked_reason: null, quarantined_until: null, skipped_tag: null, held_tag: null, notice: null, release_notes_url: null,
  notes_source: null, ...over,
}) as Schemas['UpdateOut']

test('shows the move and the bump badge', () => {
  render(<OfferSummary r={row({ bump: 'minor' })} />)
  expect(screen.getByText(/4\.0\.1 → 4\.0\.2/)).toBeInTheDocument()
  expect(screen.getByText('minor update')).toBeInTheDocument()
  expect(screen.queryByText(/read the release notes/)).toBeNull()
})

test('a major carries its note inline', () => {
  render(<OfferSummary r={row({ bump: 'major' })} />)
  expect(screen.getByText('major update')).toHaveAttribute('data-tone', 'warn')
  expect(screen.getByText('This includes a major update — read the release notes')).toBeInTheDocument()
})

test('the bump ladder colours minor and major, and leaves a patch quiet', () => {
  const { rerender } = render(<OfferSummary r={row({ bump: 'patch' })} />)
  expect(screen.getByText('patch update')).not.toHaveAttribute('data-tone')
  rerender(<OfferSummary r={row({ bump: 'minor' })} />)
  expect(screen.getByText('minor update')).toHaveAttribute('data-tone', 'info')
})

test('a warning the move carries is red', () => {
  render(<OfferSummary r={row({ risk: { kind: 'migration', note: 'the database is rewritten in place' } })} />)
  const alert = screen.getByRole('alert')
  expect(alert).toHaveAttribute('data-tone', 'fail')
  expect(alert).toHaveTextContent('Migration required: the database is rewritten in place')
})

const HINT = 'Update Stackhull; a release that handles this raises the tested version.'

test('blocked with an offer, and blocked alone', () => {
  const { rerender } = render(<OfferSummary r={row({ blocked_reason: 'on the block list' })} />)
  expect(screen.getByText(`Blocked: on the block list ${HINT}`)).toBeInTheDocument()
  rerender(<OfferSummary r={row({ available_tag: null, available_version: null, bump: null, blocked_reason: 'on the block list' })} />)
  expect(screen.getByText(`A newer version exists but is blocked: on the block list ${HINT}`)).toBeInTheDocument()
})

// WP-349: the untested offer lives on its own columns, so it never hides the validated one.
test('an untested offer is a distinct line with a text badge beside the validated offer', () => {
  render(<OfferSummary r={row({ bump: 'minor', ceiling: '4.0', untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'minor' })} />)
  expect(screen.getByText(/4\.0\.1 → 4\.0\.2/)).toBeInTheDocument()
  expect(screen.getByText(/Newer version 4\.1\.0/)).toBeInTheDocument()
  const badge = screen.getByText('not yet validated')
  expect(badge).toHaveAttribute('data-tone', 'warn')
  expect(badge.closest('.nu-untested')).not.toBeNull()
})

test('an untested-only offer still reads as a line and a badge', () => {
  render(<OfferSummary r={row({ available_tag: null, available_version: null, bump: null, ceiling: '4.0', untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'minor' })} />)
  expect(screen.queryByText(/4\.0\.1 →/)).toBeNull()
  expect(screen.getByText(/Newer version 4\.1\.0/)).toBeInTheDocument()
  expect(screen.getByText('not yet validated')).toHaveAttribute('data-tone', 'warn')
})

// WP-349 D7: a host above the ceiling is a supported state, explained in a muted line, never an alert.
test('a host running above the ceiling is told so in a muted line, not an alert', () => {
  render(<OfferSummary r={row({
    current_tag: '4.1.5', available_tag: null, available_version: null, bump: null,
    above_ceiling: true, ceiling: '4.0', untested_tag: '4.2.0', untested_version: '4.2.0', untested_bump: 'minor',
  })} />)
  const line = screen.getByText(/Running 4\.1\.5; Stackhull has validated up to 4\.0/)
  expect(line).toHaveClass('muted')
  expect(screen.queryByRole('alert')).toBeNull()
})

test('quarantine, skip, hold and notice lines', () => {
  render(<OfferSummary r={row({
    quarantined_until: '2026-10-19T00:00:00Z', skipped_tag: '4.0.0', held_tag: '4.0.2',
    notice: { kind: 'skipped', at: 'x', error_class: null, message: 'left alone' },
  })} />)
  expect(screen.getByText('Quarantined until 2026-10-19T00:00:00Z.')).toBeInTheDocument()
  expect(screen.getByText('Skipped version 4.0.0.')).toBeInTheDocument()
  expect(screen.getByText('Held at 4.0.2.')).toBeInTheDocument()
  expect(screen.getByText('left alone')).toHaveAttribute('data-kind', 'skipped')
})

test('the notes link opens in a new tab without an opener, and is absent without a URL', () => {
  const { rerender } = render(<OfferSummary r={row({ release_notes_url: 'https://example.com/r/4.0.2' })} />)
  const link = screen.getByRole('link', { name: 'Release notes' })
  expect(link).toHaveAttribute('href', 'https://example.com/r/4.0.2')
  expect(link).toHaveAttribute('target', '_blank')
  expect(link).toHaveAttribute('rel', 'noopener noreferrer')
  rerender(<OfferSummary r={row()} />)
  expect(screen.queryByRole('link')).toBeNull()
})

test('the app\'s own notes are offered only where its definition names a source', () => {
  const { rerender } = render(<OfferSummary r={row({ notes_source: 'LinuxServer/docker-sonarr' })} />)
  expect(screen.getByRole('button', { name: 'Read release notes' })).toBeInTheDocument()
  rerender(<OfferSummary r={row()} />)
  expect(screen.queryByRole('button', { name: 'Read release notes' })).toBeNull()
})

test('hasSummary is false for an idle row', () => {
  expect(hasSummary(row({ available_tag: null }))).toBe(false)
  expect(hasSummary(row())).toBe(true)
})

test('a notes URL with another scheme gets no link', () => {
  render(<OfferSummary r={row({ release_notes_url: 'javascript:alert(1)' })} />)
  expect(screen.queryByRole('link')).toBeNull()
})

/* WP-2: a digest-only move keeps the tag, so the move itself is the diff — and it counts as a summary. */
test('a digest-only move shows the digests moving under the same tag, and counts as a summary', () => {
  const r = row({
    available_tag: null, bump: null,
    current_digest: 'sha256:aaaaaaaaaaaaaaaa', available_digest: 'sha256:bbbbbbbbbbbbbbbbbb',
  })
  expect(hasSummary(r)).toBe(true)
  render(<OfferSummary r={r} />)
  expect(screen.getByText(/4\.0\.1 digest aaaaaaaaaaaa → bbbbbbbbbbbb/)).toBeInTheDocument()
  expect(screen.getByText('same tag')).toBeInTheDocument()
  expect(screen.getByText('Upstream rebuilt this tag; no release notes exist for it.')).toBeInTheDocument()
})

test('a row with nothing to say is not a summary and renders no digest line', () => {
  const r = row({ available_tag: null, bump: null, available_version: null })
  expect(hasSummary(r)).toBe(false)
  render(<OfferSummary r={r} />)
  expect(screen.queryByText(/digest/)).toBeNull()
})

test('both tags are shown verbatim, the target keeps its leading v', () => {
  render(<OfferSummary r={row({ current_tag: 'v2.38.3', available_tag: 'v2.38.4', available_version: '2.38.4' })} />)
  expect(screen.getByText(/v2\.38\.3 → v2\.38\.4/)).toBeInTheDocument()
})
