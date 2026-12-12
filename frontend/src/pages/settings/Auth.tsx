import { useMemo, useState, type FormEvent } from 'react'
import qrcode from 'qrcode-generator'
import { api, fieldMessage, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Field, Input, Toggle } from '../../components/ui/Field'
import { KeyValue } from '../../components/ui/KeyValue'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

type AuthOut = Schemas['AuthSettingsResponse']
type TotpOut = Schemas['TotpStatus']
/** What `useApi` hands a child: the last answer, its error, and a way to ask again. */
type Query<T> = { data?: T; error?: string; reload: () => void }

export const PASSWORD_ONLY_NOTE =
  'The panel login is password-only and the panel is reachable from the internet. Use a long unique password, or reach the panel through an SSH tunnel.'

export function Auth() {
  const auth = useApi<AuthOut>('/api/settings/auth')
  const edge = useApi<Schemas['EdgeSettingsResponse']>('/api/settings/edge')
  const totp = useApi<TotpOut>('/api/auth/totp')
  const domain = edge.data?.values.domain ?? null
  const error = auth.error ?? edge.error
  return (
    <div className="stack auth-settings">
      <PageHeader title="Auth" summary="The admin login, the session policy and the optional second factor." />
      {error && <p role="alert">{error}</p>}
      {/* The note only while the login really is password-only: once a factor is on it lies. */}
      {domain && totp.data?.enabled === false && <p role="note">{PASSWORD_ONLY_NOTE}</p>}
      <ChangePassword needsCode={totp.data?.enabled === true} />
      {auth.data ? <Sessions auth={auth.data} onSaved={auth.reload} /> : !error && <Panel title="Sessions" loading>{null}</Panel>}
      <TwoFactor status={totp} />
      {edge.data && <p className="muted">{`SSO cookie domain: ${domain ? `.${domain}` : 'none (no domain)'}`}</p>}
      {auth.data && <ShellAccess auth={auth.data} onSaved={auth.reload} />}
    </div>
  )
}

/** The optional second factor: enrol (QR + manual secret + a confirming code), the once-only recovery
 *  codes, and disable. `GET /api/auth/totp` drives every branch; the page never assumes the state. */
function TwoFactor({ status }: { status: Query<TotpOut> }) {
  const [phase, setPhase] = useState<
    { kind: 'idle' } | { kind: 'pending'; secret: string; uri: string } | { kind: 'codes'; codes: string[] }
  >({ kind: 'idle' })
  const [code, setCode] = useState('')
  const [saved, setSaved] = useState(false)
  const { error, run } = useAction()
  const enabled = status.data?.enabled === true

  // The secret and the codes live in this component's state only: they arrive from the enrol and
  // confirm answers, are never stored or put in a URL, and `finish` drops them.
  const begin = () => run(async () => {
    const r = await post<Schemas['TotpEnrollResult']>('/api/auth/totp/enroll')
    setCode('')
    setSaved(false)
    setPhase({ kind: 'pending', secret: r.secret, uri: r.otpauth_uri })
  })
  const confirm = (e: FormEvent) => {
    e.preventDefault()
    const sent = code
    setCode('')
    void run(async () => {
      const r = await post<Schemas['TotpConfirmResult']>('/api/auth/totp/confirm', { code: sent })
      setSaved(false)
      setPhase({ kind: 'codes', codes: r.recovery_codes })
      status.reload()
    })
  }
  const disable = () => void run(async () => {
    await api('/api/auth/totp', { method: 'DELETE' })
    setPhase({ kind: 'idle' })
    setSaved(false)
    status.reload()
  })
  const finish = () => {
    setPhase({ kind: 'idle' })
    setSaved(false)
    status.reload()
  }

  return (
    <Panel title="Two-factor authentication" loading={!status.data && !status.error}
      actions={status.data && <Badge tone={enabled ? 'ok' : 'warn'} dot>{enabled ? 'on' : 'off'}</Badge>}>
      {status.error && <p role="alert">{status.error}</p>}
      {error && <p role="alert">{error}</p>}
      {/* `codes` and `pending` come first: confirm's own reload flips `enabled` to true and the codes
          are shown only once, so the status must not pre-empt them. */}
      {status.data && (phase.kind === 'codes' ? (
        <div className="auth-2fa">
          <p>{'Save these ten recovery codes. Each works once, and they are shown only now.'}</p>
          <ol className="auth-codes">
            {phase.codes.map((c) => <li key={c} data-testid="recovery-code">{c}</li>)}
          </ol>
          <div className="actions row">
            <Button onClick={() => downloadCodes(phase.codes)}>Download codes</Button>
          </div>
          <Toggle label="I saved these recovery codes" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
          <div className="actions row">
            <Button variant="primary" disabled={!saved} onClick={finish}>Finish</Button>
          </div>
        </div>
      ) : phase.kind === 'pending' ? (
        <form onSubmit={confirm} className="auth-2fa">
          <p>Scan this code with your authenticator app, then enter the six digits it shows.</p>
          <QrCode uri={phase.uri} label="QR code for your authenticator app" />
          <p>Can't scan it? Enter this secret by hand:{' '}
            <code className="auth-secret" data-testid="totp-secret">{phase.secret}</code>
          </p>
          <Field label="Code" id="auth-totp-confirm" help="Six digits from the app.">
            <Input id="auth-totp-confirm" value={code} onChange={(e) => setCode(e.target.value)} required
              inputMode="numeric" autoComplete="one-time-code" />
          </Field>
          <div className="actions row">
            <Button type="submit" variant="primary">Confirm</Button>
            <Button variant="ghost" onClick={() => { setPhase({ kind: 'idle' }); setCode('') }}>Cancel</Button>
          </div>
        </form>
      ) : enabled ? (
        <div className="auth-2fa">
          <KeyValue label="Two-factor status" items={[
            { term: 'Enrolled', value: status.data.enrolled_at ?? 'yes' },
            { term: 'Recovery codes left', value: String(status.data.recovery_codes_left) },
          ]} />
          <p className="muted">Every sign-in and sensitive action now needs a code from your authenticator app.</p>
          <div className="actions row">
            <Button variant="danger" onClick={disable}>Turn off two-factor authentication</Button>
          </div>
        </div>
      ) : (
        <div className="auth-2fa">
          <p className="muted">Add a code from an authenticator app to the admin sign-in. Optional, but the panel controls Docker on this host.</p>
          <div className="actions row">
            <Button variant="primary" onClick={begin}>Set up two-factor authentication</Button>
          </div>
        </div>
      ))}
    </Panel>
  )
}

/** A QR drawn as an inline SVG grid from the `otpauth://` URI: no image request, no inline script or
 *  style (the CSP holds), and the dark-on-light colours are the QR's own, not the theme's. */
function QrCode({ uri, label }: { uri: string; label: string }) {
  const modules = useMemo(() => {
    const qr = qrcode(0, 'M')
    qr.addData(uri)
    qr.make()
    const count = qr.getModuleCount()
    const out: { row: number; col: number }[] = []
    for (let row = 0; row < count; row++) {
      for (let col = 0; col < count; col++) if (qr.isDark(row, col)) out.push({ row, col })
    }
    return { count, out }
  }, [uri])
  const cell = 4
  const margin = 4
  const size = (modules.count + margin * 2) * cell
  return (
    <svg className="auth-qr" role="img" aria-label={label} viewBox={`0 0 ${size} ${size}`} width={size} height={size}>
      <rect width={size} height={size} fill="#fff" />
      <g fill="#000">
        {modules.out.map(({ row, col }) => (
          <rect key={`${row}-${col}`} x={(col + margin) * cell} y={(row + margin) * cell} width={cell} height={cell} />
        ))}
      </g>
    </svg>
  )
}

/** The one-off `.txt` download; the codes come from state and never leave the browser. */
function downloadCodes(codes: string[]) {
  const text = ['StackHull recovery codes', 'Each code works once.', '', ...codes, ''].join('\n')
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'stackhull-recovery-codes.txt'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

function ShellAccess({ auth, onSaved }: { auth: AuthOut; onSaved: () => void }) {
  const { error, run } = useAction()
  const reason = auth.read_only_reasons.shell_enabled
  // Turning it on can answer 403 reauth_required: `api` opens the ReauthDialog and retries once. Off needs none.
  const set = (on: boolean) =>
    run(async () => {
      await api('/api/settings/auth', { method: 'PUT', body: { shell_enabled: on } })
      onSaved()
    })
  return (
    <Panel title="Shell access">
      <div className="field">
        <Toggle label="Allow a shell in app containers" checked={auth.values.shell_enabled}
          disabled={reason !== undefined} onChange={(e) => void set(e.target.checked)} />
        {reason !== undefined && <p className="field-help">{reason}</p>}
      </div>
      <p className="muted">
        A shell gives full command-line access inside an app container, as that container's user, including its files,
        environment and network. Turning it on asks for your password. Turning it off closes every open shell.
      </p>
      {error && <p role="alert">{error}</p>}
    </Panel>
  )
}

/** With TOTP on the server also wants a current code, the same rule as re-auth. */
function ChangePassword({ needsCode }: { needsCode: boolean }) {
  const [cur, setCur] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const [code, setCode] = useState('')
  const [done, setDone] = useState(false)
  const { error, run } = useAction()
  const submit = () => {
    const body = { current_password: cur, new_password: next, ...(needsCode && code ? { code } : {}) }
    setCur('')
    setCode('')
    setNext('')
    setAgain('')
    setDone(false)
    return run(async () => {
      // A wrong current password is a 401: shown here, not treated as a lost session.
      await post('/api/auth/password', body, 'inline')
      setDone(true)
    })
  }
  const mismatch = again !== '' && again !== next
  return (
    <Panel title="Change password">
      <form onSubmit={(e) => { e.preventDefault(); void submit() }}>
        <Field label="Current password" id="auth-current">
          <Input id="auth-current" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} />
        </Field>
        <Field label="New password" id="auth-new">
          <Input id="auth-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
        </Field>
        <Field label="Confirm new password" id="auth-again">
          <Input id="auth-again" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} />
        </Field>
        {needsCode && (
          <Field label="Authenticator code" id="auth-password-code" help="Needed while the second factor is on.">
            <Input id="auth-password-code" value={code} onChange={(e) => setCode(e.target.value)}
              inputMode="numeric" autoComplete="one-time-code" />
          </Field>
        )}
        {mismatch && <p role="alert">The two new passwords differ.</p>}
        {error && <p role="alert">{error}</p>}
        <div className="actions row">
          <Button type="submit" disabled={!cur || !next || next !== again || (needsCode && !code)}>Change password</Button>
          {done && <p role="status">Password changed. Every other login was signed out.</p>}
        </div>
      </form>
    </Panel>
  )
}

const FIELDS = [
  ['session_ttl', 'Session lifetime (hours)', 3600],
  ['session_idle', 'Idle timeout (hours)', 3600],
  ['reauth_window', 'Re-auth window (minutes)', 60],
] as const

function Sessions({ auth, onSaved }: { auth: AuthOut; onSaved: () => void }) {
  const v = auth.values
  const [d, setD] = useState<Record<string, string>>(
    Object.fromEntries(FIELDS.map(([k, , unit]) => [k, String(v[k] / unit)])),
  )
  const [saved, setSaved] = useState(false)
  const { error, failure, pending, run } = useAction()
  const save = () =>
    run(async () => {
      const patch = Object.fromEntries(
        FIELDS.filter(([k]) => !auth.read_only.includes(k)).map(([k, , unit]) => [k, Math.round(Number(d[k]) * unit)]),
      )
      await api('/api/settings/auth', { method: 'PUT', body: patch })
      setSaved(true)
      onSaved()
    })
  return (
    <Panel title="Sessions">
      <form onSubmit={(e) => { e.preventDefault(); void save() }}>
        {FIELDS.map(([k, label]) => (
          <Field key={k} label={label} id={`auth-${k}`} help={auth.read_only_reasons[k]} error={fieldMessage(failure, k)}>
            <Input id={`auth-${k}`} type="number" min="0" step="any" value={d[k]} disabled={auth.read_only.includes(k)}
              onChange={(e) => { setSaved(false); setD({ ...d, [k]: e.target.value }) }} />
          </Field>
        ))}
        {error && <p role="alert">{error}</p>}
        <div className="actions row">
          <Button type="submit" busy={pending}>Save</Button>
          {saved && <p role="status">Saved.</p>}
        </div>
      </form>
    </Panel>
  )
}
