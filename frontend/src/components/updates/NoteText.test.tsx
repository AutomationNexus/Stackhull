/* release notes are plain text: control characters are dropped, only https URLs become links, and a
   breaking change or migration reads as an alert while a plain warning stays amber. */
import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import { NoteText } from './NoteText'

test('lines are paragraphs, a https URL is a link, and http is not', () => {
  const { container } = render(<NoteText note={{
    version: 'v1.8.1',
    text: 'Fixed a thing\nRead https://example.com/notes and http://example.com/plain',
  }} />)
  expect(screen.getByRole('region', { name: 'Release notes v1.8.1' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'v1.8.1' })).toBeInTheDocument()
  const links = screen.getAllByRole('link')
  expect(links).toHaveLength(1)
  expect(links[0]).toHaveAttribute('href', 'https://example.com/notes')
  expect(container.textContent).toContain('http://example.com/plain')
})

test('a warning is amber and a breaking change or migration is an alert', () => {
  render(<NoteText note={{
    version: 'v2.0.0',
    text: 'Warning: read this\n**Breaking**: the API changed\n- Migration: run the tool',
  }} />)
  const notes = screen.getAllByRole('note')
  expect(notes[0]).toHaveClass('su-note-warn')
  expect(notes[1]).toHaveClass('su-note-alert')
  expect(notes[2]).toHaveClass('su-note-alert')
})

test('terminal control characters are stripped, not rendered', () => {
  const { container } = render(<NoteText note={{ version: 'v1', text: 'a\u001b[31mred\u0007b' }} />)
  expect(container.textContent).toContain('a[31mredb')
  // eslint-disable-next-line no-control-regex -- the assertion is that none of these characters survives
  expect(container.textContent).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/)
})

test('markdown renders as elements: bold, list, code, em, and a https link', () => {
  const { container } = render(<NoteText note={{
    version: 'v2.38.4',
    text: '**Security:** fixed [GHSA-1234](https://example.com/advisory) in `core` and _more_\n* first *item*\n* second\n## Details',
  }} />)
  expect(container.querySelector('strong')?.textContent).toBe('Security:')
  expect(screen.getByRole('link', { name: 'GHSA-1234' })).toHaveAttribute('href', 'https://example.com/advisory')
  expect(screen.getByRole('link', { name: 'GHSA-1234' })).toHaveAttribute('rel', 'noopener noreferrer')
  expect(container.querySelector('code')?.textContent).toBe('core')
  expect(container.querySelectorAll('em')).toHaveLength(2)
  expect(screen.getAllByRole('listitem').map((li) => li.textContent)).toEqual(['first item', 'second'])
  expect(container.textContent).not.toContain('**')
  expect(container.textContent).not.toContain('](')
  expect(container.textContent).toContain('Details')
  expect(container.textContent).not.toContain('##')
})

test('a javascript: link stays text and raw HTML is never parsed', () => {
  const { container } = render(<NoteText note={{
    version: 'v1',
    text: '[x](javascript:alert(1)) <img src=x onerror=alert(1)> <script>boom()</script>',
  }} />)
  expect(screen.queryByRole('link')).toBeNull()
  expect(container.querySelector('img')).toBeNull()
  expect(container.querySelector('script')).toBeNull()
  expect(container.textContent).toContain('[x](javascript:alert(1))')
  expect(container.textContent).toContain('<img src=x onerror=alert(1)>')
})
