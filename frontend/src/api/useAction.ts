/* Run a request; `error` keeps the API's own text (plus its error id) and `pending` is true from
   the start of `run` until it settles, on success and on failure alike. The rejection is swallowed, but
   `failure` keeps it so a form can read the field messages of a 422 (see `fieldMessage`). */
import { useCallback, useState } from 'react'
import { describeError, errorIdOf } from './client'

export function useAction() {
  const [error, setError] = useState<string | null>(null)
  const [errorId, setErrorId] = useState<string | null>(null)
  const [failure, setFailure] = useState<unknown>(null)
  const [pending, setPending] = useState(false)
  const run = useCallback(async (fn: () => Promise<void>) => {
    setError(null)
    setErrorId(null)
    setFailure(null)
    setPending(true)
    try {
      await fn()
    } catch (e) {
      setError(describeError(e))
      setErrorId(errorIdOf(e))
      setFailure(e)
    } finally {
      setPending(false)
    }
  }, [])
  return { error, errorId, failure, pending, run }
}
