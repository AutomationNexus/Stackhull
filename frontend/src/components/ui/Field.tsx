// Field / Input / Select / Toggle: the label is tied by htmlFor, and an error sets
// aria-invalid plus aria-describedby on the control inside the Field. Each control also works alone.
import { createContext, useContext } from 'react'
import type { InputHTMLAttributes, ReactNode, Ref, SelectHTMLAttributes } from 'react'

type FieldState = { id?: string; invalid?: boolean; describedBy?: string } | null
const FieldContext = createContext<FieldState>(null)

export function Field({ label, id, help, error, children }: {
  label: string
  id: string
  help?: string
  error?: string
  children: ReactNode
}) {
  const helpId = help ? `${id}-help` : undefined
  const errorId = error ? `${id}-error` : undefined
  const describedBy = [helpId, errorId].filter(Boolean).join(' ') || undefined
  return (
    <FieldContext.Provider value={{ id, invalid: Boolean(error), describedBy }}>
      <div className="field">
        <label htmlFor={id}>{label}</label>
        {children}
        {help && <p className="field-help" id={helpId}>{help}</p>}
        {error && <p className="field-error" id={errorId} role="alert">{error}</p>}
      </div>
    </FieldContext.Provider>
  )
}

export function Input({ id, invalid, 'aria-describedby': describedBy, ...rest }: InputHTMLAttributes<HTMLInputElement> & {
  invalid?: boolean
  ref?: Ref<HTMLInputElement> // React 19: a ref is a prop, and `rest` carries it to the <input>
}) {
  const field = useContext(FieldContext)
  return <input {...rest} id={id ?? field?.id} aria-invalid={(invalid ?? field?.invalid) || undefined}
    aria-describedby={field?.describedBy ?? describedBy} />
}

export function Select({ id, invalid, options, 'aria-describedby': describedBy, ...rest }: SelectHTMLAttributes<HTMLSelectElement> & {
  invalid?: boolean
  options: readonly { value: string; label: string }[]
}) {
  const field = useContext(FieldContext)
  return (
    <select {...rest} id={id ?? field?.id} aria-invalid={(invalid ?? field?.invalid) || undefined}
      aria-describedby={field?.describedBy ?? describedBy}>
      {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  )
}

export function Toggle({ label, id, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: string }) {
  return (
    <label className="toggle">
      <input type="checkbox" id={id} {...rest} />
      {label}
    </label>
  )
}
