/* restore previews before it applies, demands the key only when the set is encrypted, and never enables
   Apply on a failed checksum. The recovery key is cleared from the form once the job is accepted. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { RestoreDialog } from './RestoreDialog'

const set = (over: Record<string, unknown> = {}) => ({ id: 'daily', apps: ['sonarr', 'radarr'], ...over } as unknown as Schemas['BackupOut'])
const preview = (over: Record<string, unknown> = {}) => ({
  archive: 'sonarr.tar.zst', sha256_ok: true, size: 2048, free: 4096, encrypted: false, key_id: null,
  excluded: ['cache'], restarts: ['sonarr'], rotated_secrets: [], images_backup: {}, images_now: {}, warnings: [],
  ...over,
} as unknown as Schemas['RestorePreview'])

afterEach(() => vi.unstubAllGlobals())

test('Preview sends the chosen app, and Apply stays disabled until a good checksum', async () => {
  const f = stubFetch({ 'POST /api/backups/daily/restore/preview': res(preview()) })
  const onStarted = vi.fn()
  render(<RestoreDialog set={set()} onClose={vi.fn()} onStarted={onStarted} />)
  expect(screen.getByRole('heading', { name: 'Restore from daily' })).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByRole('region', { name: 'Restore preview' })).toBeInTheDocument()
  expect(screen.getByText('Archive sonarr.tar.zst: checksum ok, 2048 bytes, 4096 bytes free.')).toBeInTheDocument()
  expect(screen.getByText('Stored unencrypted; no recovery key is needed.')).toBeInTheDocument()
  const body = JSON.parse(String(sent(f, 'POST /api/backups/daily/restore/preview')?.body))
  expect(body).toEqual({ app: 'sonarr', recovery_key: null })
  expect(screen.getByRole('button', { name: 'Apply restore' })).toBeEnabled()
})

test('a failed checksum keeps Apply disabled no matter what the rest says', async () => {
  stubFetch({ 'POST /api/backups/daily/restore/preview': res(preview({ sha256_ok: false })) })
  render(<RestoreDialog set={set()} onClose={vi.fn()} onStarted={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByText(/checksum FAILED/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Apply restore' })).toBeDisabled()
})

test('an encrypted set asks for its key, and Apply sends the key and reports the job', async () => {
  let previews = 0
  const f = stubFetch({
    'POST /api/backups/daily/restore/preview': () => (++previews === 1
      ? res({ code: 'conflict', message: 'key needed', detail: { encrypted: 'key_required' } }, 409)
      : res(preview({ encrypted: true, key_id: 'k1' }))),
    'POST /api/backups/daily/restore/apply': res({ job_id: 31 }),
  })
  const onStarted = vi.fn()
  render(<RestoreDialog set={set()} onClose={vi.fn()} onStarted={onStarted} />)

  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  // the first attempt needs the key
  expect(await screen.findByRole('alert')).toHaveTextContent('This set is encrypted: enter its recovery key.')
  const key = screen.getByLabelText('Recovery key')
  expect(screen.getByRole('button', { name: 'Preview' })).toBeDisabled()
  fireEvent.change(key, { target: { value: 'AAAA-BBBB' } })
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByText('Encrypted with backup key k1.')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Apply restore' }))
  await vi.waitFor(() => expect(onStarted).toHaveBeenCalledWith(31))
  expect(JSON.parse(String(sent(f, 'POST /api/backups/daily/restore/apply')?.body))).toEqual({ app: 'sonarr', recovery_key: 'AAAA-BBBB' })
  await vi.waitFor(() => expect(key).toHaveValue(''))
})

test('a wrong key says so and clears the field', async () => {
  let n = 0
  stubFetch({
    'POST /api/backups/daily/restore/preview': () => (++n === 1
      ? res({ code: 'conflict', message: 'key needed', detail: { encrypted: 'key_required' } }, 409)
      : res({ code: 'conflict', message: 'wrong', detail: { encrypted: 'wrong_key' } }, 409)),
  })
  render(<RestoreDialog set={set()} onClose={vi.fn()} onStarted={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  const key = await screen.findByLabelText('Recovery key')
  fireEvent.change(key, { target: { value: 'WRONG' } })
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByText('That recovery key does not match this set.')).toBeInTheDocument()
  expect(key).toHaveValue('')
})
