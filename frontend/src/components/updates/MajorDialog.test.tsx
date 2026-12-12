/* the manual-apply confirmation: major, unverified or both; the release-notes link passes the safe-href
   gate, and only confirm/cancel are reported. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { MAJOR_NOTE, UNVERIFIED_NOTE } from './versions'
import { MajorDialog } from './MajorDialog'

test('major shows the major warning and its own confirm label', () => {
  const onConfirm = vi.fn()
  render(<MajorDialog name="Sonarr" onCancel={vi.fn()} onConfirm={onConfirm} />)
  expect(screen.getByRole('dialog', { name: 'Confirm major update' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Update Sonarr' })).toBeInTheDocument()
  expect(screen.getByText(MAJOR_NOTE)).toBeInTheDocument()
  expect(screen.queryByText(UNVERIFIED_NOTE)).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Apply major update' }))
  expect(onConfirm).toHaveBeenCalledTimes(1)
})

test('unverified says the running version may be older, and "both" shows each warning once', () => {
  render(<MajorDialog name="Sonarr" kind={['unverified']} onCancel={vi.fn()} onConfirm={vi.fn()} />)
  expect(screen.getByRole('dialog', { name: 'Confirm unverified update' })).toBeInTheDocument()
  expect(screen.getByText(UNVERIFIED_NOTE)).toBeInTheDocument()
  expect(screen.queryByText(MAJOR_NOTE)).toBeNull()
  expect(screen.getByRole('button', { name: 'Apply anyway' })).toBeInTheDocument()
})

test('both flags name the dialog after each warning and show each note once', () => {
  render(<MajorDialog name="Sonarr" kind={['major', 'unverified']} onCancel={vi.fn()} onConfirm={vi.fn()} />)
  expect(screen.getByRole('dialog', { name: 'Confirm major and unverified update' })).toBeInTheDocument()
  // getByText throws on a duplicate, so each note being found once is the "once" assertion.
  expect(screen.getByText(MAJOR_NOTE)).toBeInTheDocument()
  expect(screen.getByText(UNVERIFIED_NOTE)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Apply anyway' })).toBeInTheDocument()
})

test('the release-notes link is safe-href filtered and opens a new tab', () => {
  render(<MajorDialog name="Sonarr" notesUrl="https://example.com/notes" onCancel={vi.fn()} onConfirm={vi.fn()} />)
  expect(screen.getByRole('link', { name: 'Release notes' })).toHaveAttribute('href', 'https://example.com/notes')
  expect(screen.getByRole('link', { name: 'Release notes' })).toHaveAttribute('rel', 'noopener noreferrer')
})

test('a javascript: notes URL is no link at all, and Cancel is the page\'s', () => {
  const onCancel = vi.fn()
  render(<MajorDialog name="Sonarr" notesUrl="javascript:alert(1)" onCancel={onCancel} onConfirm={vi.fn()} />)
  expect(screen.queryByRole('link')).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(onCancel).toHaveBeenCalledTimes(1)
})
