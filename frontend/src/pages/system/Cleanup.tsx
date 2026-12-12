/* System → Cleanup: Preview, then the three groups — will be removed (with sizes and a total),
   kept for rollback, not managed by StackHull — and Apply, which runs the existing job against that preview id. */
import { useState } from 'react'
import { post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { JobView } from '../../components/JobView'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Table, type Column } from '../../components/ui/Table'
import { bytes, shortDigest } from './format'

type Preview = Schemas['CleanupPreview']

const REMOVED: Column<Schemas['CleanupCandidate']>[] = [
  { key: 'repo', label: 'Image', render: (c) => (c.tag ? `${c.repo}:${c.tag}` : c.repo) },
  { key: 'digest', label: 'Digest', render: (c) => <code>{shortDigest(c.digest)}</code> },
  { key: 'size', label: 'Size', num: true, render: (c) => bytes(c.size) },
  { key: 'reason', label: 'Reason' },
]

const KEPT: Column<Schemas['KeptRollback']>[] = [
  { key: 'app', label: 'App' },
  { key: 'count', label: 'Images', num: true, render: (k) => String(k.digests.length) },
  { key: 'digests', label: 'Digests', render: (k) => <span className="digests">{k.digests.map((d) => <code key={d}>{shortDigest(d)}</code>)}</span> },
]

/** Preview which images a cleanup removes, then run it as a job; only images are ever removed. */
export function Cleanup() {
  const { error, run } = useAction()
  const [preview, setPreview] = useState<Preview | null>(null)
  const [jobId, setJobId] = useState<number | null>(null)
  const [running, setRunning] = useState(false)

  const load = () =>
    run(async () => {
      setPreview(await post<Preview>('/api/system/cleanup/preview', {}))
    })
  const apply = () =>
    run(async () => {
      if (!preview) return
      setRunning(true)
      try {
        setJobId((await post<Schemas['JobAccepted']>('/api/system/cleanup/apply', { preview_id: preview.preview_id })).job_id)
      } catch (e) {
        setRunning(false)
        throw e
      }
    })
  const total = preview?.candidates.reduce((n, c) => n + c.size, 0) ?? 0
  return (
    <div className="stack system-ops">
      <PageHeader
        title="Cleanup"
        summary={
          'Removes unused Docker images only. Volumes, networks and containers are never touched, and an image an app needs ' +
          'to roll back is always kept.'
        }
        actions={<Button disabled={running} onClick={() => void load()}>Preview</Button>}
      />
      {error && <p role="alert">{error}</p>}
      {preview && (
        <>
          <Panel title="Will be removed" actions={preview.candidates.length > 0 ? <span className="muted">{`Total: ${bytes(total)}`}</span> : undefined}>
            {preview.candidates.length === 0 ? (
              <p>Nothing to remove.</p>
            ) : (
              <>
                <Table columns={REMOVED} rows={preview.candidates} rowKey={(c) => `${c.repo}@${c.digest}`} />
                <div className="actions">
                  <Button variant="danger" disabled={running} onClick={() => void apply()}>Apply</Button>
                </div>
              </>
            )}
          </Panel>
          <div className="split">
            <Panel title="Kept for rollback">
              <Table columns={KEPT} rows={preview.kept_rollback} rowKey={(k) => k.app} empty="No app has a rollback image yet." />
            </Panel>
            <Panel title="Not managed by StackHull">
              <p className="cleanup-count">{`${preview.left_alone} image${preview.left_alone === 1 ? '' : 's'}`}</p>
              <p className="muted">Left alone: an image of a repository StackHull does not manage is never removed.</p>
            </Panel>
          </div>
        </>
      )}
      {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={() => { setRunning(false); setPreview(null) }} />}
    </div>
  )
}
