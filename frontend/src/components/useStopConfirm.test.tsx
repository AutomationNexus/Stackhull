/* the one stop/restart decision: Restart queues directly unless the API says something depends on it;
   Stop always opens the dialog, which sends `confirm=true` and reports the accepted job. A failed dependents read
   is the page's error, not a thrown render. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import type { Schemas } from '../api/client'
import { res, stubFetch } from '../test/helpers'
import { useStopConfirm } from './useStopConfirm'

const dependents = (over: Partial<Record<string, unknown>> = {}) =>
  ({ confirm_required: false, required_by: [], linked_by: [], ...over } as unknown as Schemas['AppDependents'])

function Probe({ verb, onStarted, onError }: {
  verb: 'stop' | 'restart'
  onStarted: (id: number, v: string) => void
  onError: (m: string | null) => void
}) {
  const s = useStopConfirm({ appId: 'sonarr', name: 'Sonarr', onStarted, onError })
  return <><button onClick={() => void s.act(verb)}>{verb}</button><p>{s.busy ? 'busy' : 'idle'}</p>{s.dialog}</>
}

test('Restart with nothing depending on it queues at once and needs no dialog', async () => {
  stubFetch({
    'GET /api/apps/sonarr/dependents': res(dependents()),
    'POST /api/apps/sonarr/restart': res({ job_id: 9 }),
  })
  const onStarted = vi.fn()
  render(<Probe verb="restart" onStarted={onStarted} onError={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'restart' }))
  await screen.findByText('idle', {}, { timeout: 2000 })
  expect(onStarted).toHaveBeenCalledWith(9, 'restart')
  expect(screen.queryByRole('dialog')).toBeNull()
})

test('Stop always opens the dialog, and confirming sends confirm=true and closes it', async () => {
  stubFetch({
    'GET /api/apps/sonarr/dependents': res(dependents({ confirm_required: true, required_by: ['radarr'] })),
    'POST /api/apps/sonarr/stop?confirm=true': res({ job_id: 12 }),
  })
  const onStarted = vi.fn()
  render(<Probe verb="stop" onStarted={onStarted} onError={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'stop' }))
  const dialog = await screen.findByRole('dialog', { name: 'Stop Sonarr' })
  expect(dialog).toHaveTextContent('Needed by: radarr')
  fireEvent.click(screen.getByRole('button', { name: 'Stop Sonarr' }))
  await vi.waitFor(() => expect(onStarted).toHaveBeenCalledWith(12, 'stop'))
  await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
})

test('a failed dependents read is reported to the page, and the hook is not left busy', async () => {
  stubFetch({ 'GET /api/apps/sonarr/dependents': res({ code: 'internal', message: 'db down' }, 500) })
  const onError = vi.fn()
  render(<Probe verb="stop" onStarted={vi.fn()} onError={onError} />)
  fireEvent.click(screen.getByRole('button', { name: 'stop' }))
  await vi.waitFor(() => expect(onError).toHaveBeenCalledWith('db down'))
  expect(screen.getByText('idle')).toBeInTheDocument()
})
