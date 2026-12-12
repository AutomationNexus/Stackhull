import { useEffect, useState, type FormEvent } from 'react'
import { Navigate, useNavigate, useSearchParams } from 'react-router'
import { ApiError, describeError, isTransportError, post, safeNext, UNREACHABLE, type Schemas } from '../api/client'
import { useAuth } from '../auth/context'
import { Brand } from '../components/Brand'
import { ServerUnreachable } from '../components/ServerUnreachable'
import { Button } from '../components/ui/Button'
import { Field, Input, Toggle } from '../components/ui/Field'
import { useTheme } from '../components/shell/useTheme'

/**
 * The password step, and the code step. The code step exists only after
 * `POST /api/auth/login` answers `{next: "totp"}` (the password was right, a code is still owed);
 * no session cookie exists until that code passes, so AuthContext.refresh stays anonymous and this
 * page keeps rendering. The challenge cookie is HttpOnly and scoped to `/api/auth`: the browser
 * attaches it to the second request and this code never reads or stores it.
 */
export function Login() {
  const { status, error: probeError, login, refresh } = useAuth()
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [step, setStep] = useState<'password' | 'code'>('password')
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [lockedUntil, setLockedUntil] = useState(0)
  const [now, setNow] = useState(() => Date.now())
  // The login page sits outside the shell, so it applies the stored theme itself: a fresh load
  // straight at /login follows the operator's choice instead of always painting dark. Side effect only —
  // no auth behaviour changes here.
  useTheme()

  useEffect(() => {
    if (lockedUntil <= Date.now()) return
    const t = setInterval(() => {
      setNow(Date.now())
      if (Date.now() >= lockedUntil) clearInterval(t) // the countdown stops with the lock
    }, 1000)
    return () => clearInterval(t)
  }, [lockedUntil])

  if (status === 'setup') return <Navigate to="/setup" replace />
  if (status === 'authed') return <Navigate to={safeNext(params.get('next'))} replace />
  if (status === 'unreachable') return <ServerUnreachable />
  if (status === 'error') return <ServerUnreachable problem={probeError} />

  const wait = Math.max(0, Math.ceil((lockedUntil - now) / 1000))

  /** Both steps treat a 429 the same, and a wrong code's 401 carries the same text as a wrong password's. */
  function fail(err: unknown) {
    if (err instanceof ApiError && err.status === 429) {
      const s = err.retryAfter ?? 60
      setNow(Date.now())
      setLockedUntil(Date.now() + s * 1000)
      setError(`Too many attempts, try again in ${Math.ceil(s / 60)} minutes`)
    } else {
      // A rejected fetch is not a refused sign-in: say the server did not answer instead of "Sign-in failed".
      setError(err instanceof ApiError ? describeError(err) : isTransportError(err) ? UNREACHABLE : 'Sign-in failed')
    }
  }

  async function submitPassword(e: FormEvent) {
    e.preventDefault()
    const sent = password
    setPassword('')
    setError(null)
    try {
      const r = await login({ username, password: sent, rd: params.get('rd') })
      if (r.next === 'totp') {
        setStep('code') // stay here: no session exists until the code passes
        setCode('')
        setRecovery(false)
        return
      }
      if (r.redirect) window.location.assign(r.redirect)
      else navigate(safeNext(params.get('next')), { replace: true })
    } catch (err) {
      fail(err)
    }
  }

  async function submitCode(e: FormEvent) {
    e.preventDefault()
    const sent = code
    setCode('') // never held longer than the submit
    setError(null)
    try {
      // One or the other, never both: the API rejects a body that carries two.
      const body = recovery ? { recovery_code: sent } : { code: sent }
      const r = await post<Schemas['LoginResult']>('/api/auth/login/totp', { ...body, rd: params.get('rd') }, 'public')
      await refresh()
      if (r.redirect) window.location.assign(r.redirect)
      else navigate(safeNext(params.get('next')), { replace: true })
    } catch (err) {
      fail(err)
    }
  }

  const back = () => {
    setStep('password')
    setCode('') // the code is discarded with the step
    setRecovery(false)
    setError(null)
  }

  return (
    <main className="auth-page">
      <div className="auth-card glass">
        <Brand large />
        <h1>Sign in</h1>
        {step === 'password' ? (
          <>
            <p className="lead muted">Manage the apps on this host.</p>
            <form onSubmit={submitPassword}>
              <Field label="Username" id="login-username">
                <Input id="login-username" value={username} autoComplete="username"
                  onChange={(e) => setUsername(e.target.value)} required />
              </Field>
              <Field label="Password" id="login-password">
                <Input id="login-password" type="password" value={password} autoComplete="current-password"
                  onChange={(e) => setPassword(e.target.value)} required />
              </Field>
              {error && <p role="alert">{error}</p>}
              <Button type="submit" variant="primary" block disabled={wait > 0}>Sign in</Button>
            </form>
          </>
        ) : (
          <>
            <p className="lead muted">Enter the code your authenticator app shows.</p>
            <form onSubmit={submitCode}>
              <Field label={recovery ? 'Recovery code' : 'Code'} id="login-code"
                help={recovery ? 'One of the single-use codes you saved when you enrolled.' : 'Six digits.'}>
                <Input id="login-code" value={code} onChange={(e) => setCode(e.target.value)} required
                  inputMode={recovery ? undefined : 'numeric'} autoComplete={recovery ? 'off' : 'one-time-code'}
                  autoFocus />
              </Field>
              <Toggle label="Use a recovery code" checked={recovery}
                onChange={(e) => { setRecovery(e.target.checked); setCode('') }} />
              {error && <p role="alert">{error}</p>}
              <Button type="submit" variant="primary" block disabled={wait > 0}>Verify</Button>
              <Button variant="ghost" block onClick={back}>Back to password</Button>
            </form>
          </>
        )}
      </div>
    </main>
  )
}
