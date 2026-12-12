import { useId, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { ApiError, describeError, post, type Schemas } from '../api/client'
import { InstallSettings, type InstallChoices } from '../pages/apps/fields/InstallSettings'
import { exposureOf, fieldErrors } from '../pages/apps/fields/model'
import { AppIcon } from './AppIcon'
import { NEEDS_DOMAIN, acceptNote, loginNote, riskLines } from './exposure'
import { conflictLine, readConflicts } from './portConflicts'
import { Badge } from './ui/Badge'
import { Button } from './ui/Button'
import { KeyValue } from './ui/KeyValue'
import { useModal } from './useModal'

type Preview = Schemas['InstallPreview']
type Row = Record<string, unknown>
const text = (v: unknown) => (typeof v === 'string' ? v : '')
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : [])

interface Props {
  preview: Preview
  name: string
  hasIcon?: boolean
  onClose: () => void
  onStarted: (jobId: number) => void
}

/** What an install needs, connects to, stores, exposes and protects; Confirm queues `app.install`.
    the preview's exposure is the one a new install takes (the LAN fallback with no domain), so Advanced
    starts on it. An app that needs a domain cannot be confirmed until the operator picks an exposure under Advanced
    (the API refuses it otherwise). A LAN port that puts something at risk (no login of its own, a first
    visitor who becomes the administrator, no https) carries one warning line per risk, in the server's words, and
    Confirm then sends `acknowledge`: the API refuses a risky LAN install without it, and a 422 shows its message.
    so does a domain with no StackHull sign-in in front of the app (its own login is the only one):
    the first visitor to open it becomes its admin, so it is said in the domain's words.
    a manifest `install_note` (Immich's RAM) is shown under the summary; it is advice, never a gate. */
export function InstallDialog({ preview, name, hasIcon, onClose, onStarted }: Props) {
  const ref = useModal()
  const reason = useId()
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [choices, setChoices] = useState<InstallChoices>({})
  const [takeOver, setTakeOver] = useState(false)
  const routes = preview.route_takeovers ?? []
  const { storage = {}, exposure = {}, auth = {} } = preview as { storage?: Row; exposure?: Row; auth?: Row }
  const conflicts = readConflicts(preview.port_conflicts)
  const badge = storage.hardlink as { status?: string; summary?: string } | null | undefined
  const where = exposureOf(exposure)
  const lanMessages = (exposure.lan_risk_messages ?? {}) as Record<string, string>
  const domainMessages = (exposure.domain_risk_messages ?? {}) as Record<string, string>
  const chosen = choices.exposure ?? where.mode // `choices.exposure` is set only once it differs from the preview's
  // only a new install is refused: an installed app keeps the exposure it has, whatever a manifest default says
  const blocked = !preview.installed && exposure.needs_domain === true && choices.exposure === undefined
  const otherChoice = where.allowed.some((x) => x !== where.mode)
  // the risks the API names for the placement in force; shown, and so acknowledged, only while it is in force: a LAN
  // port (any of the three), or a domain once the app's own login is the only one in front of it (`auth_mode: app`)
  const authMode = choices.auth_mode ?? text(auth.mode)
  // an app with its own login says so; a login-policy app's first install renders the StackHull sign-in and
  // moves to its own login once StackHull confirms it
  const login = loginNote({
    own_login: exposure.own_login === true,
    mode: authMode,
    login_policy: auth.login_policy === true,
    creates_admin: auth.creates_admin === true,
    installed: preview.installed,
  })
  const risks = chosen === 'lan' ? riskLines({ lan_risks: Object.keys(lanMessages), lan_risk_messages: lanMessages })
    : chosen === 'domain' && authMode === 'app'
      ? riskLines({ install_exposure: 'domain', lan_risks: Object.keys(domainMessages), domain_risk_messages: domainMessages })
      : []

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    const given = Object.fromEntries(Object.entries(secrets).filter(([, v]) => v !== ''))
    setSecrets({}) // a one-shot value is never kept after the submit
    const body: Record<string, unknown> = { with_requires: preview.missing_requires.length > 0, ...choices }
    if (Object.keys(given).length > 0) body.secrets = given
    if (takeOver && routes.length > 0) body.take_over_route = routes[0]
    if (risks.length > 0) body.acknowledge = [preview.app] // the warning above is on screen: this click accepts it
    try {
      const r = await post<Schemas['JobAccepted']>(`/api/apps/${preview.app}/install`, body)
      onStarted(r.job_id)
    } catch (err) {
      const found = Object.entries(fieldErrors(err)).map(([k, v]) => `${k}: ${v.join(' ')}`).join('; ')
      // a custom app's guardrails are confirmed by saving its definition, not by this dialog
      const again = err instanceof ApiError && err.code === 'guardrail_confirmation_required'
        ? '. Open the custom app and save it again to confirm.' : ''
      setError(err instanceof ApiError ? (found || describeError(err)) + again : 'Request failed')
      setBusy(false)
    }
  }

  return (
    <dialog ref={ref} className="wide app-dialog" aria-label="Install summary" onCancel={onClose}>
      <form onSubmit={submit}>
        <h2><AppIcon id={preview.app} name={name} hasIcon={hasIcon} /> {`Install ${name}`}</h2>
        <p>{`Install ${preview.order.join(', ')}.`}</p>
        {/* the manifest's advisory line about the install's cost; shown, and never a gate */}
        {text(preview.install_note) && <p role="note" className="muted">{text(preview.install_note)}</p>}

        <h3>Requires</h3>
        {preview.requires.length === 0 && <p>Nothing else.</p>}
        <ul>
          {preview.requires.map((r) => (
            <li key={text(r.app)}>{`${text(r.app)}: ${r.installed ? 'installed' : 'will be installed'}`}</li>
          ))}
        </ul>

        <h3>Will connect to</h3>
        {preview.will_connect_to.length === 0 && <p>No links.</p>}
        <ul>
          {preview.will_connect_to.map((l) => (
            <li key={`${l.consumer}-${l.provider}-${l.capability}`}>
              {`${l.consumer} uses ${l.provider} for ${l.capability} (${l.mode === 'manual' ? 'manual step' : l.mode})`}
            </li>
          ))}
        </ul>

        <h3>Storage</h3>
        <KeyValue label="Storage" items={[
          { term: 'Config', value: <code>{text(storage.config_path)}</code> },
          { term: 'Data', value: <code>{text(storage.data_root)}</code> },
          ...(badge ? [{ term: 'Hardlinks', value: <><Badge tone={badge.status === 'ok' ? 'ok' : 'warn'}>{badge.status}</Badge> {badge.summary}</> }] : []),
        ]} />

        <h3>Ports</h3>
        {conflicts.length === 0 ? <p>No host port clashes.</p> : (
          <ul aria-label="Port clashes">
            {conflicts.map((c) => {
              const line = conflictLine(c)
              return <li key={`${c.container}-${c.container_port}-${c.proto}-${c.host_port}`} data-tone={line.tone}>{line.text}</li>
            })}
          </ul>
        )}

        <h3>Exposure</h3>
        <p>{`${text(exposure.mode)}${exposure.url ? ` at ${text(exposure.url)}` : ''}`}</p>
        {blocked && (
          <p id={reason} role="status" data-tone="warn">
            {`${NEEDS_DOMAIN}: `}
            <Link className="inline-link" to="/settings/domain">set a domain in Networking, Domain &amp; certs</Link>
            {otherChoice ? ', or choose another exposure under Advanced.' : '.'}
          </p>
        )}
        {risks.map((r) => <p key={r.code} role="status" data-tone="warn">{r.text}</p>)}
        {risks.length > 0 && <p className="muted">{acceptNote([name], risks.length)}</p>}

        <h3>Auth</h3>
        {login ? <p>{login}</p> : <p>{`Mode: ${text(auth.mode)}`}</p>}
        {list(auth.bypass_paths).length > 0 && <p>{`Without StackHull login: ${list(auth.bypass_paths).join(', ')}`}</p>}

        {routes.length > 0 && (
          <label className="dialog-secret">
            <input type="checkbox" checked={takeOver} onChange={(e) => setTakeOver(e.target.checked)} />
            {` Replace external route ${routes[0]}`}
            <small>{' The route is removed for this install and put back if it fails.'}</small>
          </label>
        )}
        {(preview.one_shot ?? []).map((n) => (
          <label key={n} className="dialog-secret">
            {preview.one_shot_labels?.[n] ?? n}
            <input type="password" autoComplete="off" value={secrets[n] ?? ''}
              onChange={(e) => setSecrets({ ...secrets, [n]: e.target.value })} />
          </label>
        ))}
        <details><summary>Advanced</summary>
          <InstallSettings preview={preview} name={name} onChange={setChoices} />
        </details>
        {error && <p role="alert">{error}</p>}
        <div className="actions">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={blocked} aria-describedby={blocked ? reason : undefined}>
            Confirm install
          </Button>
        </div>
      </form>
    </dialog>
  )
}
