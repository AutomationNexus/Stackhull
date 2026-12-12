import { useState } from 'react'
import { api } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { DNS_OWNER } from '../../lib/naming'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { Panel } from '../ui/Panel'
import { families, OWNER_LABEL, statusOf, type DnsPlan } from './types'

const STATUSES = ['will create', 'will update', 'waits for review', 'listed only', 'in sync']

/** The plan's records with owner and status filters; "Preview fresh plan" reads Cloudflare, writes nothing
 * (disabled while DNS is off: off makes no Cloudflare call). */
export function RecordsTable({ off = false }: { off?: boolean }) {
  const [all, setAll] = useState(false)
  const last = useApi<DnsPlan>(all ? '/api/dns/plan?include_kept=true' : '/api/dns/plan')
  const [fresh, setFresh] = useState<DnsPlan | null>(null)
  const [owner, setOwner] = useState('all')
  const [status, setStatus] = useState('all')
  const { error, run } = useAction()
  const plan = fresh ?? last.data
  const items = (plan?.items ?? []).filter((i) =>
    (owner === 'all' || i.record.owner === owner) && (status === 'all' || statusOf(i) === status))
  const kept = (plan?.counts as { kept?: number } | undefined)?.kept
  const preview = () => run(async () => setFresh(await api<DnsPlan>(`/api/dns/plan?fresh=true${all ? '&include_kept=true' : ''}`)))
  return (
    <Panel title="Records" loading={!last.data && !last.error}
      actions={<Button disabled={off} title={off ? 'DNS is off' : undefined} onClick={() => void preview()}>Preview fresh plan</Button>}>
      {(last.error ?? error) && <p role="alert">{last.error ?? error}</p>}
      <div className="row">
        <label className="field">Owner
          <select value={owner} onChange={(e) => setOwner(e.target.value)}>
            <option value="all">All</option>
            <option value={DNS_OWNER}>StackHull</option>
            <option value="manual">manual</option>
            <option value="foreign">not StackHull</option>
          </select>
        </label>
        <label className="field">Status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="all">All</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label className="field">
          <input type="checkbox" checked={all} onChange={(e) => { setAll(e.target.checked); setFresh(null) }} /> Show records already in sync
        </label>
      </div>
      {plan && (
        <p className="muted">
          {plan.fresh ? 'A fresh preview (nothing was written).' : `The last run's plan${plan.at ? `, ${plan.at}` : ''}.`}
          {typeof kept === 'number' ? ` ${kept} records are in sync.` : ''}
        </p>
      )}
      {items.length === 0 && <p className="muted">No records to change.</p>}
      {items.length > 0 && (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="DNS records">
          <table className="table" aria-label="DNS records">
            <thead>
              <tr><th>Name</th><th>Type</th><th>Content</th><th>Family</th><th>Proxied</th><th>Owner</th><th>Status</th><th>Source</th></tr>
            </thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.id}>
                  <td>{i.record.name}</td>
                  <td>{i.record.type}</td>
                  <td>{i.record.content}</td>
                  <td>{families(i.record.type).map((f) => <Badge key={f} tone="info">{f}</Badge>)}</td>
                  <td>{i.proxied == null ? '-' : i.proxied ? <Badge tone="warn">proxied</Badge> : 'DNS only'}</td>
                  <td>{OWNER_LABEL[i.record.owner] ?? i.record.owner}</td>
                  <td>{statusOf(i)}</td>
                  <td>{i.record.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}
