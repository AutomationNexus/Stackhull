import { useId, useState } from 'react'
import type { FormEvent } from 'react'
import { api } from '../../../api/client'
import { useAction } from '../../../api/useAction'
import { Button } from '../../../components/ui/Button'
import { put, type Shared, type StepProps } from '../steps'

type UpdateChoice = NonNullable<Shared['updates']>

const CHOICES: { value: UpdateChoice; title: string; description: string }[] = [
  {
    value: 'safe',
    title: 'Safe auto (recommended, default)',
    description: 'Patch and minor updates at or below the version StackHull has tested apply automatically in the update window. Majors and untested releases ask first.',
  },
  { value: 'notify', title: 'Notify me', description: 'Nothing is applied automatically; you are told when an update is available.' },
  { value: 'manual', title: 'Manual', description: 'Updates are only applied when you ask; nothing is announced.' },
]

const SUMMARY: Record<UpdateChoice, string> = { safe: 'Safe auto', notify: 'Notify me', manual: 'Manual' }

export function UpdatesSummary({ shared }: { shared: Shared }) {
  return <p>{`Updates: ${SUMMARY[shared.updates ?? 'safe']}`}</p>
}

export function UpdatesStep({ shared, onDone, onBack }: StepProps) {
  const [choice, setChoice] = useState<UpdateChoice>(shared.updates ?? 'safe')
  const { error, pending, run } = useAction()
  const id = useId()

  const submit = (e: FormEvent) => {
    e.preventDefault()
    void run(async () => {
      // The one knob the server has for new installs: off means "notify only", so safe auto turns it off.
      await api('/api/settings/updates', { method: 'PUT', body: { notify_only_default: choice !== 'safe' } })
      put(shared, { updates: choice })
      onDone()
    })
  }

  return (
    <form onSubmit={submit}>
      <fieldset className="setup-choice">
        <legend>How should installed apps update?</legend>
        {CHOICES.map((c) => (
          <div key={c.value}>
            <label>
              <input type="radio" name={`${id}-updates`} value={c.value} checked={choice === c.value}
                disabled={pending} aria-describedby={`${id}-${c.value}`} onChange={() => setChoice(c.value)} />
              {c.title}
            </label>
            <p className="field-help" id={`${id}-${c.value}`}>{c.description}</p>
          </div>
        ))}
      </fieldset>
      {error && <p role="alert">{error}</p>}
      <div className="actions setup-foot">
        <Button onClick={onBack} disabled={pending}>Back</Button>
        <Button type="submit" variant="primary" disabled={pending}>Continue</Button>
      </div>
    </form>
  )
}
