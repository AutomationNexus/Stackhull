import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { Cleanup } from './Cleanup'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => vi.unstubAllGlobals())

const D = (c: string) => `sha256:${c.repeat(64)}`
const preview = (
  candidates: Schemas['CleanupPreview']['candidates'] = [
    { repo: 'lscr.io/linuxserver/sonarr', tag: '', digest: D('a'), size: 2048, reason: 'old image of a StackHull repository' },
    { repo: '<none>', tag: '', digest: D('b'), size: 1024, reason: 'dangling' },
  ],
): Schemas['CleanupPreview'] => ({
  preview_id: 'p1',
  candidates,
  kept_rollback: [{ app: 'sonarr', digests: [D('c'), D('d')] }],
  left_alone: 3,
  expires_in: 600,
})
const expired = res({ code: 'not_found', message: 'the cleanup preview is unknown or expired' }, 404)

test('Preview shows the three groups: removed with total, kept for rollback, left alone', async () => {
  const f = stubFetch({ 'POST /api/system/cleanup/preview': res(preview()) })
  render(<Cleanup />)
  expect(screen.getByText(/never touched/)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }))
  const removed = within(await screen.findByRole('region', { name: 'Will be removed' }))
  expect(removed.getByText('lscr.io/linuxserver/sonarr')).toBeInTheDocument()
  expect(removed.getByText('aaaaaaaaaaaa')).toBeInTheDocument()
  expect(removed.getByText('2.0 KiB')).toBeInTheDocument()
  expect(removed.getByText('dangling')).toBeInTheDocument()
  expect(removed.getByText('Total: 3.0 KiB')).toBeInTheDocument()
  const kept = within(screen.getByRole('region', { name: 'Kept for rollback' }))
  expect(kept.getByRole('cell', { name: 'sonarr' })).toBeInTheDocument()
  expect(kept.getByText('cccccccccccc')).toBeInTheDocument()
  const left = within(screen.getByRole('region', { name: 'Not managed by StackHull' }))
  expect(left.getByText('3 images')).toBeInTheDocument()
  expect(sent(f, 'POST /api/system/cleanup/preview')).toBeDefined()
})

test('Apply posts the preview id and opens the job view; the button is disabled while it runs', async () => {
  const f = stubFetch({
    'POST /api/system/cleanup/preview': res(preview()),
    'POST /api/system/cleanup/apply': res({ job_id: 9 }, 202),
  })
  render(<Cleanup />)
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Apply' }))
  expect(await screen.findByRole('region', { name: 'Job 9' })).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/system/cleanup/apply')!.body as string)).toEqual({ preview_id: 'p1' })
  expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled()
})

test('nothing to remove offers no Apply', async () => {
  stubFetch({ 'POST /api/system/cleanup/preview': res(preview([])) })
  render(<Cleanup />)
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByText('Nothing to remove.')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Apply' })).not.toBeInTheDocument()
})

test('an expired preview shows the API message and re-enables Apply', async () => {
  stubFetch({ 'POST /api/system/cleanup/preview': res(preview()), 'POST /api/system/cleanup/apply': expired })
  render(<Cleanup />)
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Apply' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('unknown or expired')
  expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled()
})

test('an unexpected failure shows its daemon error id; a validation failure shows none', async () => {
  stubFetch({
    'POST /api/system/cleanup/preview': res(
      { code: 'internal', message: 'boom', detail: { error_id: 'abcdef123456' } }, 500,
    ),
  })
  render(<Cleanup />)
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('boom (Error id: abcdef123456)')

  stubFetch({ 'POST /api/system/cleanup/preview': res({ code: 'invalid', message: 'bad input' }, 400) })
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('bad input')
  expect(screen.getByRole('alert')).not.toHaveTextContent('Error id')
})
