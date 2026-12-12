/* Topbar: breadcrumb and page title from the route, the live jobs indicator, the recent-events
   popover, the user menu (name + log out) and the theme switch. It reads existing endpoints only —
   `GET /api/system/info` (polled by `useSystemInfo`) and the newest five `GET /api/activity` rows, which
   is this product's event feed (there is no `/api/events` route). */
import { useEffect, useState } from 'react'
import { NavLink, useLocation } from 'react-router'
import { api, type Schemas } from '../../api/client'
import { useSystemInfo } from '../../hooks/useSystemInfo'
import { ago } from '../../pages/dashboard/format'
import { Badge, StatusDot } from '../ui/Badge'
import { Button } from '../ui/Button'
import { Clock, LogOut } from '../ui/icons'
import { crumbsFor } from './crumbs'
import type { ThemeControl } from './useTheme'

type EventItem = Schemas['ActivityItem']

/** How many rows the popover shows, and how many it asks the API for. */
const RECENT = 5

export function Topbar({ username, onLogout, theme, onOpenPalette }: {
  username: string | null
  onLogout: () => void
  theme: ThemeControl
  onOpenPalette: () => void
}) {
  const loc = useLocation()
  const { data } = useSystemInfo()
  const [open, setOpen] = useState(false)
  const [events, setEvents] = useState<EventItem[] | null>(null)
  const [eventsError, setEventsError] = useState<string | null>(null)

  const running = data?.jobs_running ?? 0
  const interrupted = data?.jobs_interrupted ?? 0
  const crumbs = crumbsFor(loc.pathname)

  // The popover fetches when it opens, so a closed shell makes no event request at all.
  useEffect(() => {
    if (!open) return
    let live = true
    api<Schemas['ActivityList']>(`/api/activity?limit=${RECENT}`)
      .then((d) => {
        if (live) setEvents(d.items.slice(0, RECENT))
      })
      .catch((e: unknown) => {
        if (live) setEventsError(e instanceof Error ? e.message : 'request failed')
      })
    return () => {
      live = false
    }
  }, [open])

  // Escape closes the popover; the toggle keeps focus, so the keyboard never gets lost.
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open])

  return (
    <header className="topbar">
      <ol className="crumbs">
        {crumbs.map((c, i) => (
          <li key={`${c.label}-${i}`} aria-current={i === crumbs.length - 1 ? 'page' : undefined}>
            {c.to && i < crumbs.length - 1 ? <NavLink to={c.to}>{c.label}</NavLink> : c.label}
          </li>
        ))}
      </ol>
      <div className="topbar-actions">
        {/* No aria-label: the visible label and the shortcut hint are both part of the content, so the
            accessible name is the content — an override would omit the ⌘K text (label in name). */}
        <Button className="palette-trigger" aria-keyshortcuts="Control+K Meta+K" onClick={onOpenPalette}>
          <span className="palette-trigger-label">Search or jump to</span>
          <kbd>⌘K</kbd>
        </Button>

        <NavLink to="/jobs" className="jobs" title="Jobs"
          aria-label={`Jobs: ${running} running${interrupted ? `, ${interrupted} interrupted` : ''}`}>
          <StatusDot tone={interrupted ? 'warn' : running ? 'info' : 'ok'} />
          <span>{running} running</span>
          {interrupted > 0 && <Badge tone="warn">{interrupted} interrupted</Badge>}
        </NavLink>

        <div className="popover-wrap">
          <Button variant="ghost" className="btn-icon" aria-label="Recent events" title="Recent events"
            aria-expanded={open} aria-controls="recent-events"
            onClick={() => {
              if (!open) setEventsError(null) // a fresh open starts without the previous failure
              setOpen(!open)
            }}
            icon={<Clock />} />
          {open && (
            <div className="popover" id="recent-events" role="group" aria-label="Recent events">
              {eventsError ? (
                <p className="muted">Events are unavailable right now.</p>
              ) : events === null ? (
                <p className="muted">Loading events…</p>
              ) : events.length === 0 ? (
                <p className="muted">No events yet.</p>
              ) : (
                <ul className="events">
                  {events.map((e) => (
                    <li key={e.id}>
                      <span className="event-action">{e.action}</span>
                      {e.target && <span className="event-target muted">{e.target}</span>}
                      <time dateTime={e.ts} className="muted">{ago(e.ts)}</time>
                    </li>
                  ))}
                </ul>
              )}
              <NavLink to="/audit" className="popover-all" onClick={() => setOpen(false)}>Audit log</NavLink>
            </div>
          )}
        </div>

        <Button variant="ghost" className="btn-icon" aria-label="Switch theme" title="Switch theme"
          onClick={theme.toggle}
          icon={<svg width={16} height={16} viewBox="0 0 24 24" fill="none" stroke="currentColor"
            strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
          </svg>} />

        <div className="user-menu" role="group" aria-label="User">
          <span className="avatar" aria-hidden="true">{username?.[0]?.toUpperCase() ?? '?'}</span>
          <span className="user-name">{username}</span>
          <Button variant="ghost" size="sm" className="logout" onClick={onLogout} aria-label="Log out"
            icon={<LogOut />}>Log out</Button>
        </div>
      </div>
    </header>
  )
}
