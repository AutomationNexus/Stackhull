/* The command palette: ⌘K / Ctrl+K jumps to a sidebar destination or an installed app. It also adds
   "Install <stack>" for each stack that is not complete; it opens the Store with that stack's dialog (`?stack=`).
   Navigation only — the requests are reads of `GET /api/apps` and `GET /api/stacks`, and no row ever sends a mutation. */
import { useEffect, useId, useMemo, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent } from 'react'
import { useNavigate } from 'react-router'
import type { Schemas } from '../api/client'
import { useApi } from '../api/useApi'
import { NAV } from '../nav'
import { Input } from './ui/Field'
import { useModal } from './useModal'

/** Rows shown at once; the live region still reports every match. */
const VISIBLE = 12

interface Item {
  key: string
  name: string
  path: string
  /** Matched by its name only: the path is a query on a page that has a destination of its own. */
  nameOnly?: boolean
}

const NAV_ITEMS: Item[] = NAV.map((n) => ({ key: `nav:${n.path}`, name: n.label, path: n.path }))

function matches(item: Item, needle: string): boolean {
  return item.name.toLowerCase().includes(needle) || (!item.nameOnly && item.path.toLowerCase().includes(needle))
}

/** Mounted inside the authenticated shell, so /login and /setup never get the shortcut or the dialog. */
export function CommandPalette({ open, onOpen, onClose }: {
  open: boolean
  onOpen: () => void
  onClose: () => void
}) {
  // The listener stays here, not in the dialog: ⌘K has to work while the palette is closed.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || e.altKey || !(e.metaKey || e.ctrlKey)) return
      e.preventDefault()
      if (open) onClose()
      else onOpen()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open, onOpen, onClose])

  return open ? <PaletteDialog onClose={onClose} /> : null
}

function PaletteDialog({ onClose }: { onClose: () => void }) {
  const ref = useModal()
  const navigate = useNavigate()
  const apps = useApi<Schemas['AppList']>('/api/apps')
  const stacks = useApi<Schemas['StackList']>('/api/stacks') // a failed read just leaves the Install entries out
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const listId = `palette-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`
  const optionId = (i: number) => `${listId}-option-${i}`

  const items = useMemo<Item[]>(() => [
    ...NAV_ITEMS,
    ...(apps.data?.apps ?? [])
      .filter((a) => a.installed)
      .map((a) => ({ key: `app:${a.id}`, name: a.name, path: `/apps/${a.id}` })),
    ...(stacks.data?.stacks ?? [])
      .filter((s) => s.members.some((m) => !m.installed))
      .map((s) => ({ key: `stack:${s.id}`, name: `Install ${s.title}`, path: `/store?stack=${encodeURIComponent(s.id)}`, nameOnly: true })),
  ], [apps.data, stacks.data])

  const needle = query.trim().toLowerCase()
  const hits = needle ? items.filter((i) => matches(i, needle)) : items
  const shown = hits.slice(0, VISIBLE)
  // One source of truth for the highlight: state may lag a changed result list.
  const current = shown.length ? Math.min(active, shown.length - 1) : -1

  function choose(i: number) {
    const item = shown[i]
    if (!item) return
    navigate(item.path) // navigation only; the route change unmounts the dialog
    onClose()
  }

  function onKeyDown(e: ReactKeyboardEvent<HTMLInputElement>) {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (shown.length) setActive((i) => (i + 1) % shown.length)
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (shown.length) setActive((i) => (i - 1 + shown.length) % shown.length)
    } else if (e.key === 'Home') {
      e.preventDefault()
      setActive(0)
    } else if (e.key === 'End') {
      e.preventDefault()
      setActive(shown.length ? shown.length - 1 : 0)
    } else if (e.key === 'Enter') {
      e.preventDefault()
      choose(current)
    }
  }

  // A click that lands on the dialog itself is the backdrop; clicks inside its box hit a child.
  function onBackdrop(e: MouseEvent<HTMLDialogElement>) {
    if (e.target !== ref.current) return
    const box = e.currentTarget.getBoundingClientRect()
    if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom) onClose()
  }

  const count = `${hits.length} ${hits.length === 1 ? 'result' : 'results'}`

  return (
    <dialog ref={ref} className="palette" aria-label="Command palette" onCancel={onClose}
      onClick={onBackdrop} onKeyDown={(e) => { if (e.key === 'Escape') { e.preventDefault(); onClose() } }}>
      <div className="palette-search">
        <Input type="text" role="combobox" aria-label="Search pages and apps" aria-expanded="true"
          aria-controls={listId} aria-activedescendant={current >= 0 ? optionId(current) : undefined}
          aria-autocomplete="list" autoFocus placeholder="Search pages and apps…" value={query}
          onChange={(e) => { setQuery(e.target.value); setActive(0) }} onKeyDown={onKeyDown} />
      </div>
      <ul className="palette-list" id={listId} role="listbox" aria-label="Destinations">
        {shown.map((it, i) => (
          <li key={it.key} id={optionId(i)} role="option" aria-selected={i === current}
            onMouseMove={() => setActive(i)} onClick={() => choose(i)}>
            <span className="palette-name">{it.name}</span>
            <span className="palette-path">{it.path}</span>
          </li>
        ))}
      </ul>
      {shown.length === 0 && <p className="palette-empty">{`No destination matches “${query.trim()}”.`}</p>}
      {hits.length > VISIBLE && (
        <p className="palette-foot">{`Showing ${VISIBLE} of ${count}. Type to narrow.`}</p>
      )}
      <p className="sr-only" aria-live="polite">{count}</p>
    </dialog>
  )
}
