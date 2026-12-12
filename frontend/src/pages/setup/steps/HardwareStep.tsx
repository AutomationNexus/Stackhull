/* "This machine" (Phase 5): cores, memory, free space and GPU, read from the host and compared against
   what runs comfortably. Informational only: nothing here blocks the setup or changes a default. */
import type { Schemas } from '../../../api/client'
import { useApi } from '../../../api/useApi'
import { Button } from '../../../components/ui/Button'
import { KeyValue } from '../../../components/ui/KeyValue'
import { Skeleton } from '../../../components/ui/Skeleton'
import { bytes } from '../../system/format'
import type { StepProps } from '../steps'

const GIB = 1024 ** 3
const COMFORTABLE_MEMORY = 4 * GIB
const COMFORTABLE_DISK = 20 * GIB

export const HardwareStep = ({ onDone, onBack }: StepProps) => {
  const hw = useApi<Schemas['HardwareOut']>('/api/system/hardware')
  const h = hw.data
  const notes: string[] = []
  if (h?.memory && h.memory.total < COMFORTABLE_MEMORY) {
    notes.push(`This machine has ${bytes(h.memory.total)} of memory; StackHull and a few apps are comfortable from ${bytes(COMFORTABLE_MEMORY)}.`)
  }
  for (const d of h?.disks ?? []) {
    if (d.free < COMFORTABLE_DISK) notes.push(`${d.name}: ${bytes(d.free)} free; keep at least ${bytes(COMFORTABLE_DISK)} for app data and updates.`)
  }
  if (h?.gpu === false) notes.push('No GPU devices were found: media apps will transcode on the CPU.')
  const items = h && [
    { term: 'CPU cores', value: h.cpu_count ?? 'unknown' },
    { term: 'Memory', value: h.memory ? `${bytes(h.memory.total)} total, ${bytes(h.memory.available)} available` : 'unknown' },
    ...h.disks.map((d) => ({ term: `Free space (${d.name})`, value: `${bytes(d.free)} of ${bytes(d.total)}` })),
    { term: 'Graphics', value: h.gpu === null ? 'unknown' : h.gpu ? 'GPU devices found' : 'no GPU devices' },
  ]
  return (
    <div>
      <p className="muted">What this machine offers. Nothing here blocks the setup.</p>
      {hw.error && <p role="alert">{hw.error}</p>}
      {hw.loading && <Skeleton lines={4} />}
      {items && <KeyValue label="This machine" items={items} />}
      {notes.length > 0 && (
        <div role="note">
          {notes.map((n) => <p key={n}>{n}</p>)}
        </div>
      )}
      <div className="actions setup-foot">
        <Button onClick={onBack}>Back</Button>
        <Button variant="primary" onClick={onDone}>Continue</Button>
      </div>
    </div>
  )
}
