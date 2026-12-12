/* The dashboard's "By stack" view: one compact row per stack that has an installed app, with its title,
   a dot per installed member (the state word in the dot's name) and the roll-up line; the title links to the
   Installed page, where the stack's apps are managed. It reads `/api/stacks` only while this view is chosen. */
import { Link } from 'react-router'
import type { Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { StackRollup } from '../../components/StackRollup'
import { StatusDot } from '../../components/ui/Badge'
import { STATE_TONE } from './stateTone'

export function StackView() {
  const stacks = useApi<Schemas['StackList']>('/api/stacks')
  if (stacks.error) return <p role="alert">{stacks.error}</p>
  if (!stacks.data) return <p className="loading">Loading...</p>
  const list = stacks.data.stacks.filter((s) => s.rollup.installed > 0)
  if (list.length === 0) return <p>No installed app belongs to a stack yet. <Link to="/store">Open the store</Link>.</p>
  return (
    <ul className="stack-rows" aria-label="Stacks">
      {list.map((s) => (
        <li key={s.id}>
          <Link to="/apps">{s.title}</Link>
          <span className="stack-dots">
            {s.members.filter((m) => m.installed).map((m) => (
              <StatusDot key={m.id} tone={STATE_TONE[m.state] ?? 'info'} label={`${m.name} ${m.state}`} />
            ))}
          </span>
          <StackRollup rollup={s.rollup} />
        </li>
      ))}
    </ul>
  )
}
