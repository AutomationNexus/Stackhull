import { useId, type InputHTMLAttributes } from 'react'
import { Field, Input } from '../ui/Field'

type Props = Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange'> & {
  label: string
  /** The API's reason this field can't change now; set means disabled. */
  reason?: string
  /** Help shown while the field is editable; a `reason` replaces it. */
  help?: string
  /** The API's message for this field after a refused save: shown beside it, and the input is marked invalid. */
  error?: string
  onChange: (value: string) => void
}

/**
 * One settings row: the label and its help on the left, the control on the right, on the
 * Field and Input. A read-only field is disabled and shows the API's own reason as its help,
 * which the input also announces as its description. Props and the accessible name are unchanged.
 */
export function Setting({ label, reason, help, error, onChange, id, ...input }: Props) {
  const auto = useId()
  return (
    <div className="setting-row" data-locked={reason !== undefined || undefined}>
      <Field label={label} id={id ?? auto} help={reason ?? help} error={error}>
        <Input {...input} disabled={reason !== undefined || input.disabled} onChange={(e) => onChange(e.target.value)} />
      </Field>
    </div>
  )
}
