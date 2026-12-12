/* "Install stack": the checklist of one stack's apps in a native modal dialog. The core apps start
   ticked, the installed ones are listed and locked, and the members of an exclusive switch group (the desk
   servers: only one can be installed) are one radio set with a "None" choice. Confirm starts the stack's
   install plan; the caller shows its progress (PlanProgress on /api/stacks/plan). With no domain an app that needs
   one is disabled with a link to Settings, Domain & certs, and is left out of the first ticks. A ticked app
   whose row warns about its LAN port is sent in `acknowledge`: the server refuses a risky LAN install
   without it, so the acknowledgement follows the warning on screen and a 422 shows the server's own message. */
import { useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { ApiError, describeError, post, type Schemas } from '../api/client'
import { fieldErrors } from '../pages/apps/fields/model'
import { acceptNote, riskLines } from './exposure'
import { conflictLine, readConflicts } from './portConflicts'
import { StackChecklist } from './StackChecklist'
import { corePicks, warned } from './stackPicks'
import { Button } from './ui/Button'
import { useModal } from './useModal'

type Stack = Schemas['StackOut']

interface Props {
  stack: Stack
  onClose: () => void
  /** The server accepted the plan (202): the caller closes the dialog and follows the plan. */
  onStarted: () => void
  /** Another plan is live (409): the dialog stays open with the reason and the caller follows that plan. */
  onConflict?: () => void
}

/** The modules a 422 names, from the refusal's `detail`. */
function missingModules(err: unknown): { app: string; module: string }[] {
  const found = err instanceof ApiError ? err.detail?.kernel_modules : undefined
  return Array.isArray(found) ? (found as { app: string; module: string }[]) : []
}

export function StackInstallDialog({ stack, onClose, onStarted, onConflict }: Props) {
  const ref = useModal()
  const [picked, setPicked] = useState<string[]>(() => corePicks(stack))
  const [error, setError] = useState<string | null>(null)
  const [modules, setModules] = useState<{ app: string; module: string }[]>([])
  const [ports, setPorts] = useState<Schemas['StackMemberPorts'][]>([])
  const [busy, setBusy] = useState(false)

  // what the install would clash over, read once against one probe. Advice only: a failed read shows nothing
  // and the install itself reports a clash at its allocation step.
  useEffect(() => {
    let live = true
    post<Schemas['StackPortsPreview']>(`/api/stacks/${stack.id}/install/preview`)
      .then((p) => { if (live) setPorts(p.members) })
      .catch(() => undefined)
    return () => { live = false }
  }, [stack.id])

  // in the stack's own order, whatever order the boxes were ticked in; an app that needs a domain is never sent
  const apps = stack.members.filter((m) => !m.installed && !m.needs_domain && picked.includes(m.id)).map((m) => m.id)
  const n = apps.length
  const warnedApps = stack.members.filter((m) => apps.includes(m.id) && warned(m))
  const portLines = ports.flatMap((m) => {
    const name = stack.members.find((x) => x.id === m.app)?.name ?? m.app
    return readConflicts(m.port_conflicts).map((c) => ({
      key: `${m.app}-${c.container}-${c.container_port}-${c.proto}-${c.host_port}`, name, ...conflictLine(c),
    }))
  })

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (n === 0) return
    setBusy(true)
    setError(null)
    setModules([])
    try {
      const acknowledge = warnedApps.map((m) => m.id)
      await post<Schemas['SetupInstallJob']>(`/api/stacks/${stack.id}/install`, acknowledge.length ? { apps, acknowledge } : { apps })
      onStarted()
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError('Another install plan is running. Its progress is shown on this page.')
        onConflict?.()
      } else if (err instanceof ApiError) {
        setError(Object.entries(fieldErrors(err)).map(([k, v]) => `${k}: ${v.join(' ')}`).join('; ') || describeError(err))
        setModules(missingModules(err))
      } else {
        setError('Request failed')
      }
      setBusy(false)
    }
  }

  return (
    <dialog ref={ref} className="wide app-dialog stack-dialog" aria-label={`Install ${stack.title}`} onCancel={onClose}>
      <form onSubmit={submit}>
        <h2>{`Install ${stack.title}`}</h2>
        <p>{stack.blurb}</p>
        <StackChecklist stack={stack} value={picked} onChange={setPicked}
          domainLink={(m) => (
            <Link className="inline-link" to="/settings/domain" aria-label={`Set a domain for ${m.name}`}>Set a domain</Link>
          )} />
        {warnedApps.length > 0 && <p className="muted">{acceptNote(warnedApps.map((m) => m.name), warnedApps.flatMap(riskLines).length)}</p>}
        {portLines.length > 0 && (
          <>
            <h3>Ports</h3>
            <ul aria-label="Port clashes">
              {portLines.map((l) => <li key={l.key} data-tone={l.tone}>{`${l.name}: ${l.text}`}</li>)}
            </ul>
          </>
        )}
        <p className="muted">
          Apps a ticked app needs are added automatically. Each app installs with its defaults; you can change its
          settings on its page afterwards.
        </p>
        {error && <p role="alert">{error}</p>}
        {modules.length > 0 && (
          <ul aria-label="Missing kernel modules">
            {modules.map((m) => <li key={`${m.app}-${m.module}`}>{`${m.app}: ${m.module}`}</li>)}
          </ul>
        )}
        <div className="actions">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={n === 0}>
            {`Install ${n} ${n === 1 ? 'app' : 'apps'}`}
          </Button>
        </div>
      </form>
    </dialog>
  )
}
