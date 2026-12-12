/* "Needs attention": the first block under the dashboard heading. It shows the critical and
   warning items (at most six) from the one shell-wide `useAttention` answer; when there are none it collapses to a
   single quiet line, and while the first answer is on its way it holds exactly that line's height with no spinner
   and no skeleton, so a quiet host never sees the page jump. Info items live on the `/attention` page.
   A failed refresh keeps what the last answer said (the list, or the quiet line) and warns beside it; a failed
   first load, with no answer ever received, says so and offers Retry — it never claims all is well. Links only:
   nothing here changes anything. */
import { useId } from 'react'
import { Link } from 'react-router'
import { Alert } from '../../components/ui/Alert'
import { Button } from '../../components/ui/Button'
import { useAttention } from '../../hooks/useAttention'
import { AttentionList } from '../attention/AttentionList'

/** The panel lists this many urgent rows; the rest are one click away on the page. */
export const PANEL_ROWS = 6

const notes = (n: number) => `${n} ${n === 1 ? 'note' : 'notes'}`

export function AttentionPanel() {
  const { items, urgent, counts, generatedAt, loading, error, refreshing, reload } = useAttention()
  const id = useId()
  // "Failed first load" means no answer was ever received: an empty answer followed by a failed refresh is still quiet.
  const state = loading ? 'loading' : urgent.length > 0 ? 'urgent' : error && generatedAt === null ? 'error' : 'quiet'
  const quiet = state === 'quiet'
  const more = urgent.length > PANEL_ROWS

  return (
    <section className="panel attention-panel" aria-labelledby={id} aria-busy={loading || undefined} data-state={state}>
      <div className="panel-head">
        <h2 id={id}>Needs attention</h2>
        {quiet && <p className="attention-quiet" title="Nothing needs attention">Nothing needs attention</p>}
        {quiet && counts.info > 0 && <Link to="/attention">{notes(counts.info)}</Link>}
      </div>
      {state === 'error' && (
        <div className="panel-body attention-error">
          <Alert tone="fail">{error}</Alert>
          <Button size="sm" onClick={reload} busy={refreshing}>Retry</Button>
        </div>
      )}
      {state === 'urgent' && (
        <div className="panel-body">
          {error && <Alert tone="warn">Could not refresh: {error}</Alert>}
          <AttentionList items={urgent.slice(0, PANEL_ROWS)} onChanged={reload} />
          {more && <Link to="/attention" className="inline-link attention-more">Show all ({items.length})</Link>}
          {!more && counts.info > 0 && <Link to="/attention" className="inline-link attention-more">{notes(counts.info)}</Link>}
        </div>
      )}
      {quiet && error && (
        <div className="panel-body">
          <Alert tone="warn">Could not refresh: {error}</Alert>
        </div>
      )}
    </section>
  )
}
