import { useId } from 'react'
import { Button } from '../../../components/ui/Button'
import { Input, Select, Toggle } from '../../../components/ui/Field'
import { Field } from './Field'
import type { Draft, Errors, Extra, Spec } from './model'

function SettingField({ spec, value, errors, onChange }: { spec: Spec; value: string | boolean | null; errors: Errors; onChange: (v: string | boolean | null) => void }) {
  const id = useId()
  const at = `settings.${spec.key}`
  const hint = spec.default === null || spec.default === undefined ? 'no default (not set)' : `default: ${String(spec.default)}`
  const text = typeof value === 'string' ? value : ''
  const reset = <Button size="sm" variant="ghost" type="button" disabled={value === null} onClick={() => onChange(null)}>{`Reset ${spec.label}`}</Button>
  if (spec.type === 'bool') {
    return (
      <div className="env-setting">
        <Toggle label={spec.label} checked={value === null ? spec.default === true : value === true} onChange={(e) => onChange(e.target.checked)} />
        {spec.help && <p className="field-help">{spec.help}</p>}
        {reset}
      </div>
    )
  }
  return (
    <div className="env-setting">
      <Field label={spec.label} errors={errors} at={at} id={id} help={spec.help ? `${spec.help} (${hint})` : hint}>
        {spec.type === 'enum'
          ? <Select value={text} onChange={(e) => onChange(e.target.value === '' ? null : e.target.value)}
              options={[{ value: '', label: `(default${spec.default ? `: ${String(spec.default)}` : ''})` }, ...(spec.choices ?? []).map((c) => ({ value: c, label: c }))]} />
          : <Input type={spec.type === 'int' ? 'number' : 'text'} value={text} min={spec.min ?? undefined} max={spec.max ?? undefined}
              maxLength={spec.type === 'string' ? spec.max_length : undefined} onChange={(e) => onChange(e.target.value)} />}
      </Field>
      {reset}
    </div>
  )
}

/** The manifest's editable settings, generated from its schema. */
export function SettingsFields({ specs, draft, errors, onChange }: {
  specs: Spec[]; draft: Draft; errors: Errors; onChange: (key: string, v: string | boolean | null) => void
}) {
  return (
    <div className="env-settings">
      {specs.map((s) => <SettingField key={s.key} spec={s} value={draft[s.key] ?? null} errors={errors} onChange={(v) => onChange(s.key, v)} />)}
    </div>
  )
}

/** Free-form extra variables: a secret's value is write-only (shown as dots, replaced by typing a new one). */
export function ExtraEnvFields({ rows, errors, onChange }: { rows: Extra[]; errors: Errors; onChange: (rows: Extra[]) => void }) {
  const set = (i: number, patch: Partial<Extra>) => onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))
  return (
    <div className="env-extra">
      <h4>Extra environment variables</h4>
      {(errors.extra_env ?? []).map((m) => <p key={m} role="alert" className="field-error">{m}</p>)}
      {rows.map((r, i) => (
        <div className="row" key={i}>
          <Field label="Name" errors={errors} at={`extra_env.${i}.name`}>
            <Input value={r.name} onChange={(e) => set(i, { name: e.target.value })} />
          </Field>
          <Field label="Value" errors={errors} at={`extra_env.${i}.value`}>
            <Input type={r.secret ? 'password' : 'text'} autoComplete={r.secret ? 'new-password' : undefined} value={r.value ?? ''} placeholder={r.value === undefined ? '•••' : undefined}
              onChange={(e) => set(i, { value: e.target.value })} />
          </Field>
          <Toggle label="Secret" checked={r.secret} onChange={(e) => set(i, { secret: e.target.checked, value: e.target.checked ? r.value : r.value ?? '' })} />
          <Button size="sm" variant="ghost" type="button" onClick={() => onChange(rows.filter((_, j) => j !== i))}>{`Remove ${r.name || 'variable'}`}</Button>
        </div>
      ))}
      <Button size="sm" type="button" onClick={() => onChange([...rows, { name: '', secret: false, value: '' }])}>Add variable</Button>
    </div>
  )
}
