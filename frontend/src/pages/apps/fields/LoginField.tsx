import { useState } from 'react'
import { Button } from '../../../components/ui/Button'
import { Toggle } from '../../../components/ui/Field'
import { message, type Auth } from './model'

interface Props {
  name: string
  auth: Auth
  exposure: string
  /** The mode in force (or, in the install dialog, the one chosen). */
  mode: string
  installing?: boolean
  onSet: (mode: string) => Promise<void>
}

/**
 * The Login switch: one "Require StackHull login" switch between the app's single SSO mode and
 * its own login. An app without both gets a one-line note instead; the panel never offers to switch an
 * app's own login off.
 */
export function LoginField({ name, auth, exposure, mode, installing, onSet }: Props) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const sso = auth.allowed.find((m) => m !== 'app')
  const own = auth.allowed.includes('app')
  const warning = `${name} will be reachable from the internet behind its own login only. The StackHull login is no longer required for it.`

  async function set(m: string) {
    setError(null)
    setPending(false)
    try {
      await onSet(m)
    } catch (e) {
      setError(message(e)) // the switch stays where it was: `mode` only changes on success
    }
  }
  const choose = (m: string) => (m === 'app' && exposure === 'domain' ? setPending(true) : void set(m))

  if (sso === undefined || !own) {
    if (auth.allowed.length === 0) return null
    return (
      <fieldset className="field-group">
        <legend>Login</legend>
        <p className="field-help">{own ? 'Uses its own login only' : 'Always behind the StackHull login'}</p>
        {mode === 'sso+bypass' && auth.bypass_paths.length > 0 && <p className="field-help">{`Without StackHull login: ${auth.bypass_paths.join(', ')}`}</p>}
      </fieldset>
    )
  }
  return (
    <fieldset className="field-group">
      <legend>Login</legend>
      <Toggle label="Require StackHull login" checked={mode !== 'app'} onChange={(e) => choose(e.target.checked ? sso : 'app')} />
      {pending && (
        <div role="alert" className="confirm-box">
          <p>{warning}</p>
          <div className="actions row">
            <Button variant="danger" onClick={() => void set('app')}>Turn off StackHull login</Button>
            <Button onClick={() => setPending(false)}>Keep StackHull login</Button>
          </div>
        </div>
      )}
      {mode === 'app' && exposure === 'domain' && <p role="status" data-tone="warn">{warning}</p>}
      {installing && (
        <p className="field-help">{`${name}'s own login is not checked until it is running. StackHull checks it after the install and turns the StackHull login back on if it is off.`}</p>
      )}
      {mode === 'sso+bypass' && auth.bypass_paths.length > 0 && <p className="field-help">{`Without StackHull login: ${auth.bypass_paths.join(', ')}`}</p>}
      {error && <p role="alert">{error}</p>}
    </fieldset>
  )
}
