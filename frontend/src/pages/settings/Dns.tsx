import { useState, type ReactNode } from 'react'
import { useApi } from '../../api/useApi'
import { BackupsPanel } from '../../components/dns/BackupsPanel'
import { DnsHeader } from '../../components/dns/DnsHeader'
import { FactsCard } from '../../components/dns/FactsCard'
import { ImportPanel } from '../../components/dns/ImportPanel'
import { LanRewrites } from '../../components/dns/LanRewrites'
import { ManualEditor } from '../../components/dns/ManualEditor'
import { RecordsTable } from '../../components/dns/RecordsTable'
import { ReviewPanel } from '../../components/dns/ReviewPanel'
import type { DnsStatus } from '../../components/dns/types'
import { Badge } from '../../components/ui/Badge'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Tabs, type TabItem } from '../../components/ui/Tabs'

/** Settings → DNS: mode, facts, then the plan, review queue, manual rows, import and backups as tabs.
 *  Every panel mounts once and is only hidden when its tab is inactive, so drafts and fetched lists survive a
 *  tab switch. The plan remount counters (`plan`, `side`) keep their exact meaning. */
export function Dns() {
  const status = useApi<DnsStatus>('/api/dns/status')
  // `plan` remounts the records table; `side` also remounts the review queue and backups (a panel that changed
  // itself reloads itself and only bumps `plan`).
  const [plan, setPlan] = useState(0)
  const [side, setSide] = useState(0)
  const [tab, setTab] = useState<string>('plan')
  const own = () => { setPlan((v) => v + 1); status.reload() }
  const changed = () => { setSide((v) => v + 1); own() }
  const pending = status.data?.pending ?? 0
  const tabs: TabItem[] = [
    { id: 'plan', label: 'Plan' },
    // The badge reads the count the status call already carries (no extra request); approving or rejecting
    // reloads status through `own()`, so it stays current.
    { id: 'review', label: pending > 0
      ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--sp-1)' }}>Review<Badge tone="info">{pending}</Badge></span>
      : 'Review' },
    { id: 'manual', label: 'Manual' },
    { id: 'import', label: 'Import' },
    { id: 'backups', label: 'Backups' },
  ]
  const panel = (id: string, children: ReactNode) => (
    <div role="tabpanel" id={`dns-panel-${id}`} aria-labelledby={`dns-tab-${id}`} hidden={tab !== id}>
      <div className="stack">{children}</div>
    </div>
  )
  return (
    <div className="stack nu-page">
      <PageHeader title="DNS" summary="StackHull keeps your Cloudflare zone in step with this host. Changes to records it does not own wait for your review." />
      {status.error && <p role="alert">{status.error}</p>}
      {!status.data && !status.error && <Panel title="Mode and run" loading>{null}</Panel>}
      {status.data && (
        <>
          <DnsHeader status={status.data} onChanged={changed} />
          <FactsCard status={status.data} />
          <Tabs label="DNS sections" tabs={tabs} value={tab} onChange={setTab} idPrefix="dns" />
          {panel('plan', <>
            <LanRewrites />
            <RecordsTable key={`plan-${plan}`} off={status.data.mode === 'off'} />
          </>)}
          {panel('review', <ReviewPanel key={`review-${side}`} onChanged={own} />)}
          {panel('manual', <ManualEditor hostV6={status.data.facts.host_v6} onChanged={changed} />)}
          {panel('import', <ImportPanel onChanged={changed} off={status.data.mode === 'off'} />)}
          {panel('backups', <BackupsPanel key={`backups-${side}`} onChanged={own} />)}
        </>
      )}
    </div>
  )
}
