import { useId, useState } from 'react'
import { api, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { fieldErrors } from '../../pages/apps/fields/model'
import { Button } from '../ui/Button'
import { Input } from '../ui/Field'

type Put = Schemas['MediaSettingsPutResponse']

/** One editable list as compact rows, each with its `Remove …` button, and an `Add …` row below. */
function List({ title, noun, items, onChange }: { title: string; noun: string; items: string[]; onChange: (v: string[]) => void }) {
  const [draft, setDraft] = useState('')
  const id = useId()
  const add = () => {
    const name = draft.trim()
    if (name && !items.includes(name)) onChange([...items, name])
    setDraft('')
  }
  return (
    <fieldset className="media-list">
      <legend>{title}</legend>
      <ul className="compact-rows" aria-label={title}>
        {items.length === 0 && <li className="muted">None yet.</li>}
        {items.map((x) => (
          <li key={x}>
            <span className="row-name">{x}</span>
            <Button size="sm" variant="ghost" aria-label={`Remove ${x}`} onClick={() => onChange(items.filter((i) => i !== x))}>Remove</Button>
          </li>
        ))}
      </ul>
      <div className="add-row">
        <label htmlFor={id}>{`New ${noun}`}</label>
        <Input id={id} value={draft} onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add() } }} />
        <Button size="sm" aria-label={`Add ${noun}`} onClick={add}>Add</Button>
      </div>
    </fieldset>
  )
}

/**
 * Torrent categories and media libraries (compact rows). Removing one never deletes its
 * folder; the save answer says what was created and what was left in place.
 */
export function MediaEditor({ initial, onSaved }: { initial: { categories: string[]; libraries: string[] }; onSaved: () => void }) {
  const [categories, setCategories] = useState(initial.categories)
  const [libraries, setLibraries] = useState(initial.libraries)
  const [result, setResult] = useState<Put | null>(null)
  const [errors, setErrors] = useState<string[]>([])
  const { error, pending, run } = useAction()

  const save = () =>
    run(async () => {
      setResult(null)
      setErrors([])
      try {
        setResult(await api<Put>('/api/settings/media', { method: 'PUT', body: { categories, libraries } }))
        onSaved()
      } catch (e) {
        setErrors(Object.values(fieldErrors(e)).flat())
        throw e
      }
    })

  return (
    <form className="media-editor" onSubmit={(e) => { e.preventDefault(); void save() }}>
      <div className="media-lists">
        <List title="Categories" noun="category" items={categories} onChange={setCategories} />
        <List title="Libraries" noun="library" items={libraries} onChange={setLibraries} />
      </div>
      {errors.map((m) => <p key={m} role="alert">{m}</p>)}
      {error && errors.length === 0 && <p role="alert">{error}</p>}
      <div className="save-bar">
        <Button type="submit" variant="primary" busy={pending}>Save categories and libraries</Button>
      </div>
      {result && (
        <div role="status">
          <p>{result.created.length ? `Created: ${result.created.join(', ')}.` : 'Nothing to create.'}</p>
          {result.left_in_place.length > 0 && (
            <p>{`Left in place (nothing is deleted): ${result.left_in_place.join(', ')}.`}</p>
          )}
        </div>
      )}
    </form>
  )
}
