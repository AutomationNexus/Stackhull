/* "Needs attention": everything the host is asking for, grouped Critical, Warning, Info.
   It reads the one shell-wide `useAttention` answer (the dashboard panel and the sidebar badge read the same),
   so it sends no request of its own; "Refresh" is the shared reload. Read-only: each row links to the page that
   fixes it, and nothing here changes anything. */
import { Alert } from '../components/ui/Alert'
import { Button } from '../components/ui/Button'
import { EmptyState } from '../components/ui/EmptyState'
import { PageHeader } from '../components/ui/PageHeader'
import { Panel } from '../components/ui/Panel'
import { useAttention } from '../hooks/useAttention'
import { AttentionList } from './attention/AttentionList'
import { SEVERITY_LABEL, groupBySeverity } from './attention/model'
import { ago } from './dashboard/format'

/** "2 critical, 1 warning, 3 info" for the header (no closing period); only the severities that have items. */
function summary(counts: { critical: number; warning: number; info: number }): string {
  const parts = [
    counts.critical > 0 && `${counts.critical} critical`,
    counts.warning > 0 && `${counts.warning} ${counts.warning === 1 ? 'warning' : 'warnings'}`,
    counts.info > 0 && `${counts.info} info`,
  ].filter((p): p is string => p !== false)
  return parts.length > 0 ? parts.join(', ') : 'Nothing needs attention'
}

export function Attention() {
  const { items, counts, generatedAt, loading, error, refreshing, reload } = useAttention()

  const checked = generatedAt ? ago(generatedAt) : ''
  const groups = groupBySeverity(items)
  // A failed first load: no answer was ever received. An empty answer then a failed refresh is not one.
  const failedFirst = error !== undefined && generatedAt === null

  return (
    <div className="stack attention-page">
      <PageHeader
        title="Needs attention"
        summary={loading || failedFirst ? undefined : `${summary(counts)}.${checked ? ` Checked ${checked}.` : ''}`}
        actions={<Button onClick={reload} busy={loading || refreshing}>Refresh</Button>}
      />
      {error !== undefined && (
        failedFirst
          ? <Alert tone="fail">{error}</Alert>
          : <Alert tone="warn">Could not refresh: {error}</Alert>
      )}
      {loading && <Panel title="Checking the host" loading>{null}</Panel>}
      {!loading && !failedFirst && groups.length === 0 && <EmptyState title="Nothing needs attention.">All checks are quiet.</EmptyState>}
      {groups.map((g) => (
        <Panel key={g.severity} title={`${SEVERITY_LABEL[g.severity]} (${g.items.length})`}>
          <AttentionList items={g.items} onChanged={reload} />
        </Panel>
      ))}
    </div>
  )
}
