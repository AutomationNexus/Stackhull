/* One list renderer for the dashboard panel and the `/attention` page. A row is a severity icon and its
   word (never colour alone), the kind's own small glyph, the server's title and detail as plain text, and then
   the app, the age and the action as links. The action passes `safeAction`, or the row has no link at all. Links
   are router `Link`s to in-app paths only; nothing here mutates anything. */
import { createElement, useState } from 'react'
import { Link } from 'react-router'
import { Button } from '../../components/ui/Button'
import { ago, when } from '../dashboard/format'
import { SEVERITY_ICON, SEVERITY_LABEL, kindIcon, safeAction, severityOf, type AttentionItem } from './model'
import { SafeApplyDialog } from './SafeApplyDialog'

function Row({ item, onChanged }: { item: AttentionItem; onChanged: () => void }) {
  const severity = severityOf(item)
  const SeverityIcon = SEVERITY_ICON[severity]
  const action = safeAction(item.action)
  const age = item.since ? ago(item.since) : ''
  // Only an update row has an action this page can take: everything else is a link to the page that fixes it.
  const [applying, setApplying] = useState(false)
  return (
    <li className="attention-row" data-severity={severity} data-kind={item.kind}>
      <SeverityIcon className="attention-sev" size={18} />
      <div className="attention-body">
        <p className="attention-title">
          <span className="sr-only">{SEVERITY_LABEL[severity]}: </span>
          {createElement(kindIcon(item.kind), { className: 'attention-kind' })}
          {item.title}
        </p>
        <p className="attention-detail">{item.detail}</p>
        {(item.app_id || age || action || item.kind === 'update.available') && (
          <p className="attention-meta">
            {item.app_id && <Link to={`/apps/${encodeURIComponent(item.app_id)}`}>{item.app_id}</Link>}
            {age && item.since && <time dateTime={item.since} title={when(item.since)}>{age}</time>}
            {action && <Link to={action.to}>{action.label}</Link>}
            {item.kind === 'update.available' && (
              <Button size="sm" variant="ghost" onClick={() => setApplying(true)}>Safe updates…</Button>
            )}
          </p>
        )}
      </div>
      {applying && <SafeApplyDialog onClose={() => setApplying(false)} onQueued={onChanged} />}
    </li>
  )
}

export function AttentionList({ items, onChanged = () => undefined }: {
  items: readonly AttentionItem[]
  /** Called after an action here changed the host, so the page can read the list again. */
  onChanged?: () => void
}) {
  return (
    <ul className="attention-list">
      {items.map((item) => <Row key={item.id} item={item} onChanged={onChanged} />)}
    </ul>
  )
}
