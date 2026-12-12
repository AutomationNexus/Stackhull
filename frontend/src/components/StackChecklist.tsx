/* The checklist of one stack's apps, shared by the install dialog and the setup wizard: one checkbox per
   member that is not installed, the installed ones listed and locked, and the members of an exclusive switch group
   as a radio set with a "None" choice. It holds no state: `value` is the ticked ids and `onChange` returns the new
   ones.
   each row says where the app will live (Domain / LAN / Internal), an app that needs a domain the host has
   not got is disabled with that reason and a link to set one. A LAN port that puts something at risk (no
   login behind it, a first visitor who becomes the administrator, no https) carries one warning line per risk, in
   the server's words; so does an app on a domain with no StackHull sign-in in front of it (the first
   visitor becomes its admin: finish setup right after install). The install sends `acknowledge` for the ticked apps
   that show one. The row also says where the app's login leaves it ("Uses its own login (StackHull creates the
   admin)", "Behind StackHull sign-in", or the transitional "Securing… then switches to its own login"). The label stays the
   app's name alone; the extras are described to the input by `aria-describedby`. */
import { useId, type ReactNode } from 'react'
import type { Schemas } from '../api/client'
import { onlyOneNote } from '../pages/store/groups'
import { NEEDS_DOMAIN, loginNote, riskLines, whereLabel } from './exposure'
import { exclusive, exclusiveGroups, holderOf, type Member } from './stackPicks'

type Stack = Schemas['StackOut']

const whereId = (uid: string, m: Member) => `${uid}-${m.id}-where`
const warnId = (uid: string, m: Member, code: string) => `${uid}-${m.id}-warn-${code}`
const loginId = (uid: string, m: Member) => `${uid}-${m.id}-login`
const noteId = (uid: string, m: Member) => `${uid}-${m.id}-note`

/** where the app's login leaves it, for a row that can still be installed. */
const login = (m: Member) => (m.needs_domain ? '' : loginNote({
  own_login: m.own_login,
  mode: m.install_auth_mode,
  login_policy: m.login_policy,
  creates_admin: m.creates_admin,
  installed: m.installed,
}))

/** The warning lines of a row: none for an app that needs a domain (it cannot be installed, so no port is chosen). */
const warnings = (m: Member) => (m.needs_domain ? [] : riskLines(m))

/** The small label beside a row's name: where the app will live, or why it cannot be picked. */
const whereText = (m: Member) => (m.needs_domain ? NEEDS_DOMAIN : whereLabel(m.install_exposure))

/** The ids of what describes a row's input: its where-label, its warning, and `held` (the note of a rival that
    holds its switch group: that app cannot be installed, so its exposure is not said). */
function describedBy(uid: string, m: Member, held?: string): string | undefined {
  const ids = held
    ? [held]
    : [whereText(m) ? whereId(uid, m) : '', login(m) ? loginId(uid, m) : '', m.install_note ? noteId(uid, m) : '',
       ...warnings(m).map((w) => warnId(uid, m, w.code))]
  return ids.filter(Boolean).join(' ') || undefined
}

/** What follows a row's name: the muted where-label (or "Needs a domain" and the link), then the warning. */
function RowNotes({ uid, m, domainLink }: { uid: string; m: Member; domainLink?: (m: Member) => ReactNode }) {
  const where = whereText(m)
  const said = login(m)
  return (
    <>
      {where && <small id={whereId(uid, m)} className="muted app-where">{where}</small>}
      {said && <small id={loginId(uid, m)} className="muted app-login">{said}</small>}
      {m.install_note && <small id={noteId(uid, m)} className="muted" role="note">{m.install_note}</small>}
      {m.needs_domain && domainLink?.(m)}
      {warnings(m).map((w) => (
        <small key={w.code} id={warnId(uid, m, w.code)} role="note" className="app-row-warn">{w.text}</small>
      ))}
    </>
  )
}

export function StackChecklist({ stack, value, onChange, legend = 'Apps', prefix, domainLink }: {
  stack: Stack
  value: string[]
  onChange: (ids: string[]) => void
  /** The legend of the checkbox set. */
  legend?: string
  /** Put before each radio set's legend when the stack's own title is not otherwise on screen. */
  prefix?: string
  /** The link beside "Needs a domain": the caller knows where setting a domain happens (a settings page, a wizard step). */
  domainLink?: (m: Member) => ReactNode
}) {
  const uid = useId()
  const plain = stack.members.filter((m) => !exclusive(m))
  const groups = exclusiveGroups(stack)

  return (
    <>
      {plain.length > 0 && (
        <fieldset className="app-picker">
          <legend>{legend}</legend>
          {plain.map((m) => (
            m.installed ? (
              <label key={m.id}>
                <input type="checkbox" checked disabled readOnly />
                {m.name}
                <small className="muted">{' already installed'}</small>
              </label>
            ) : (
              <div key={m.id} className="app-row">
                <label>
                  <input type="checkbox" checked={!m.needs_domain && value.includes(m.id)} disabled={m.needs_domain}
                    aria-describedby={describedBy(uid, m)}
                    onChange={(e) => onChange(e.target.checked ? [...value, m.id] : value.filter((x) => x !== m.id))} />
                  {m.name}
                </label>
                <RowNotes uid={uid} m={m} domainLink={domainLink} />
              </div>
            )
          ))}
        </fieldset>
      )}

      {[...groups].map(([g, list]) => {
        const sw = exclusive(list[0])
        const ids = list.map((m) => m.id)
        const chosen = value.find((x) => ids.includes(x)) ?? ''
        const pick = (id: string) => onChange([...value.filter((x) => !ids.includes(x)), ...(id ? [id] : [])])
        const done = stack.members.filter((m) => m.installed && exclusive(m)?.group === g)
        return (
          <fieldset key={g} className="app-picker">
            <legend>{`${prefix ? `${prefix}: ` : ''}${sw?.title ?? g} (pick one)`}</legend>
            {done.map((m) => (
              <label key={m.id}>
                {/* its own name: in the set's name it and "None" would both be checked, and the browser keeps one */}
                <input type="radio" name={`${uid}-${g}-installed`} checked disabled readOnly />
                {m.name}
                <small className="muted">{' already installed'}</small>
              </label>
            ))}
            <label>
              <input type="radio" name={`${uid}-${g}`} checked={chosen === ''} onChange={() => pick('')} />
              None
            </label>
            {list.map((m) => {
              const holder = holderOf(stack, m)
              return (
                <div key={m.id} className="app-row">
                  <label>
                    <input type="radio" name={`${uid}-${g}`} checked={chosen === m.id}
                      disabled={holder !== null || m.needs_domain}
                      aria-describedby={describedBy(uid, m, holder ? `${uid}-${m.id}-held` : undefined)}
                      onChange={() => pick(m.id)} />
                    {m.name}
                    {holder && <small id={`${uid}-${m.id}-held`} className="muted" role="note">{` ${onlyOneNote(sw?.title ?? g, holder)}`}</small>}
                  </label>
                  {!holder && <RowNotes uid={uid} m={m} domainLink={domainLink} />}
                </div>
              )
            })}
          </fieldset>
        )
      })}
    </>
  )
}
