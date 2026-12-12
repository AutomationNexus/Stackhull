/* Route-level error boundary: a page that throws shows a panel in place of its own content, so the
   shell's nav and topbar keep working. App.tsx keys it by pathname, so leaving the broken page resets it.
   A page chunk that no longer exists (a tab left open across a self-update asks for a hashed file the new
   wheel dropped, or a daemon restart or network blip) is not a crash: it gets a Reload prompt instead of
   an error id. */
import { Component, createRef, type ErrorInfo, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Button } from './ui/Button'
import { isChunkLoadError } from './chunkLoadError'

type State = { error: Error | null; id: string }

/** The short, stable id an operator can quote; `randomUUID` when the browser has it, random hex otherwise. */
function newId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID()
  return Math.random().toString(16).slice(2, 10).padEnd(8, '0')
}

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null, id: '' }
  private idRef = createRef<HTMLSpanElement>()

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error, id: newId() }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    if (isChunkLoadError(error)) {
      // No id is shown for this case, so none is logged: the operator is told to reload.
      console.error('A page chunk failed to load (stale after an update?)', error)
      return
    }
    // The same id the operator sees, so a screenshot and this line can be matched; the full id follows.
    console.error(`Error id: ${this.state.id.slice(0, 8)} (full ${this.state.id})`, error, info.componentStack)
  }

  /** Clipboard first; the selection fallback needs no permission prompt. */
  private copy = async () => {
    const text = this.state.id.slice(0, 8)
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
        return
      }
    } catch {
      // fall through to selecting the text
    }
    const el = this.idRef.current
    if (!el) return
    const range = document.createRange()
    range.selectNodeContents(el)
    const selection = window.getSelection()
    selection?.removeAllRanges()
    selection?.addRange(range)
    document.execCommand?.('copy')
  }

  render() {
    const { error, id } = this.state
    if (!error) return this.props.children
    if (isChunkLoadError(error)) {
      // A full reload fetches the new index.html and its new chunk names. Only on a click: reloading by itself
      // could loop while the server is genuinely down.
      return (
        <section className="panel" aria-label="Page needs a reload">
          <div className="panel-head"><h2>This page could not be loaded.</h2></div>
          <div className="panel-body">
            <p role="alert" data-tone="warn">StackHull may have been updated or restarted while this tab was open. Reload to try again.</p>
            <div className="actions row">
              <Button variant="primary" onClick={() => window.location.reload()}>Reload</Button>
            </div>
          </div>
        </section>
      )
    }
    const short = id.slice(0, 8)
    return (
      <section className="panel" aria-label="Page error">
        <div className="panel-head"><h2>This page hit an error</h2></div>
        <div className="panel-body">
          <p role="alert" data-tone="fail">Only this page stopped: the rest of the panel still works, and the menu can take you elsewhere.</p>
          <p><code>{error.message || String(error)}</code></p>
          <p className="muted">
            Error id: <span ref={this.idRef}>{short}</span>{' '}
            <button type="button" className="btn-sm" onClick={() => void this.copy()}>Copy</button>
          </p>
          <div className="actions row">
            <button type="button" onClick={() => window.location.reload()}>Reload</button>
            <Link to="/">Back to the dashboard</Link>
          </div>
        </div>
      </section>
    )
  }
}
