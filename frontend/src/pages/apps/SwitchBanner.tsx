/* The parked-app banner and the alias list of a switch group. A banner stands for one switch row that
   still needs the operator: parked (rollback or finalize), interrupted (rollback) or rolled back (finalize).
   Past the rollback window the banner is a warning and both actions stay. Rollback and finalize both need a
   recent re-auth; the dialog is the client's. The queued job is handed to the caller, which follows it. */
import { useState } from 'react'
import { Link } from 'react-router'
import { api, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PhraseDialog } from '../../components/PhraseDialog'
import { SwitchDialog } from './SwitchDialog'
import { DATA_LOSS, PENDING, parkedSide } from './switchRules'

type Switch = Schemas['SwitchOut']
type Group = Schemas['SwitchGroupOut']

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : 'an unknown date')

export function SwitchBanner({ sw, link = false, onJob }: {
  sw: Switch
  /** Show a link to the app that took over (the Installed list). */
  link?: boolean
  onJob: (jobId: number) => void
}) {
  const [asking, setAsking] = useState<'rollback' | 'finalize' | null>(null)
  const { error, run } = useAction()
  const [working, setWorking] = useState(false)
  const parked = parkedSide(sw)
  const canRollback = sw.state === 'parked' || sw.state === 'interrupted'
  const canFinalize = sw.state === 'parked' || sw.state === 'rolled_back'
  const expired = sw.window_expired

  const rollback = async () => {
    setWorking(true)
    await run(async () => {
      const r = await post<Schemas['JobAccepted']>(`/api/switches/${sw.id}/rollback`)
      setAsking(null)
      onJob(r.job_id)
    })
    setWorking(false)
  }

  let text: string
  if (sw.state === 'rolled_back') text = `${sw.from_app} is back. ${sw.to_app} is parked until you finalize.`
  else if (sw.state === 'interrupted') text = `The switch from ${sw.from_app} to ${sw.to_app} was interrupted. ${sw.from_app} is parked.`
  else if (expired) text = `The rollback window for ${sw.from_app} ended on ${day(sw.window_end)}. ${sw.from_app} is still parked.`
  else text = `${sw.from_app} is parked until ${day(sw.window_end)}.`

  return (
    <section className="nu-confirm" aria-label={`Switch ${sw.id}`} role={expired ? 'alert' : 'status'}
      data-tone={expired || sw.state === 'interrupted' ? 'warn' : 'neutral'}>
      <p>
        <Badge tone={expired || sw.state === 'interrupted' ? 'warn' : 'info'} dot>{sw.state.replace('_', ' ')}</Badge>{' '}
        {text}
        {link && <> <Link to={`/apps/${sw.to_app}`}>{`Open ${sw.to_app}`}</Link></>}
      </p>
      {sw.restored !== null && <p>{sw.restored ? 'The old app was restored.' : 'The old app was not restored.'}</p>}
      {sw.rollback_error && <p role="alert">{`Rollback failed: ${sw.rollback_error}`}</p>}
      {sw.rollback_warnings.length > 0 && <ul aria-label="Rollback warnings">{sw.rollback_warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
      {sw.retained_path && <p>{`Kept at `}<code>{sw.retained_path}</code></p>}
      {error && <p role="alert">{error}</p>}
      <div className="actions row">
        {canRollback && <Button size="sm" onClick={() => setAsking('rollback')}>{`Roll back to ${sw.from_app}`}</Button>}
        {canFinalize && <Button size="sm" variant="danger" onClick={() => setAsking('finalize')}>{`Finalize ${parked}`}</Button>}
      </div>
      {asking === 'rollback' && (
        <div className="nu-confirm" role="alertdialog" aria-label="Roll back?">
          <p>{`Roll back to ${sw.from_app}? ${DATA_LOSS}`}</p>
          <div className="actions row">
            <Button size="sm" variant="danger" busy={working} onClick={() => void rollback()}>Confirm rollback</Button>
            <Button size="sm" variant="ghost" onClick={() => setAsking(null)}>Keep</Button>
          </div>
        </div>
      )}
      {asking === 'finalize' && (
        <PhraseDialog title={`Finalize ${parked}`} phrase={`FINALIZE ${parked}`} confirmLabel="Finalize"
          onCancel={() => setAsking(null)}
          onSubmit={async (confirm) => {
            const r = await post<Schemas['JobAccepted']>(`/api/switches/${sw.id}/finalize`, { confirm })
            setAsking(null)
            onJob(r.job_id)
          }}>
          <p>{`This deletes ${parked}'s retained config, its snapshot and its secrets. It cannot be undone.`}</p>
        </PhraseDialog>
      )}
    </section>
  )
}

/** The group's stable name and each alias it kept, each with an inline confirm and a re-authed Remove. */
export function SwitchAliases({ group, onChanged }: { group: Group; onChanged: () => void }) {
  const [message, setMessage] = useState<string | null>(null)
  const [asking, setAsking] = useState<string | null>(null)
  const { error, run } = useAction()
  const remove = (label: string) =>
    run(async () => {
      const r = await api<Schemas['AliasRemoved']>(
        `/api/switch-groups/${encodeURIComponent(group.group)}/aliases/${encodeURIComponent(label)}`, { method: 'DELETE' })
      setAsking(null)
      setMessage(`${label} removed: ${r.dns_note || 'the DNS delete waits in DNS review.'}`)
      onChanged()
    })
  // The result message outlives the alias: removing the last one must not hide it.
  if (!group.fqdn && group.aliases.length === 0 && !message && !error) return null
  return (
    <section aria-label={`${group.title} names`}>
      {group.fqdn && <p>{`Stable name: `}<code>{group.fqdn}</code></p>}
      {group.aliases.length > 0 && (
        <ul>
          {group.aliases.map((a) => (
            <li key={a.label}>
              <code>{a.name ?? a.label}</code>{` (kept from ${a.from_app}) `}
              <Button size="sm" variant="danger" onClick={() => setAsking(a.label)}>{`Remove ${a.label}`}</Button>
              {asking === a.label && (
                <div className="nu-confirm" role="alertdialog" aria-label={`Remove ${a.label}?`}>
                  <p>{`Remove the alias ${a.name ?? a.label}? Its route goes away and the DNS delete waits in DNS review.`}</p>
                  <div className="actions row">
                    <Button size="sm" variant="danger" onClick={() => void remove(a.label)}>Confirm remove</Button>
                    <Button size="sm" variant="ghost" onClick={() => setAsking(null)}>Keep</Button>
                  </div>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {error && <p role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}
    </section>
  )
}

/** On an app page: Switch actions on the installed member, the banners of its group's open switches and its aliases.
    Renders nothing for an app that is in no switch group, or while the reads have not answered (a failed read too). */
export function SwitchSection({ appId, installed, busy, onJob }: {
  appId: string
  installed: boolean
  busy: boolean
  onJob: (jobId: number) => void
}) {
  const groups = useApi<Schemas['SwitchGroupList']>('/api/switch-groups')
  const switches = useApi<Schemas['SwitchList']>('/api/switches')
  const store = useApi<Schemas['AppList']>('/api/apps?installed=false')
  const [to, setTo] = useState<string | null>(null)
  const g = groups.data?.groups.find((x) => x.members.includes(appId))
  if (!g) return null
  const open = (switches.data?.switches ?? []).filter((s) => s.group === g.group && PENDING.includes(s.state))
  const holds = installed && g.installed_member === appId && g.exclusive && g.active_switch === null
  // A target must be free, not parked, and list this app among its own `can_switch_from` sources.
  const from = (m: string) => store.data?.apps.find((a) => a.id === m)?.switch?.can_switch_from.includes(appId) === true
  const targets = holds ? g.members.filter((m) => m !== appId && !g.installed.includes(m) && !g.parked.includes(m) && from(m)) : []
  const changed = () => { groups.reload(); switches.reload() }
  return (
    <div className="stack" aria-label="Switch">
      {open.map((s) => <SwitchBanner key={s.id} sw={s} onJob={onJob} />)}
      {g.active_switch !== null && <p role="status" data-tone="neutral">{`A switch of the ${g.title} is running.`}</p>}
      {targets.length > 0 && (
        <div className="actions row">
          {targets.map((m) => (
            <Button key={m} size="sm" disabled={busy} onClick={() => setTo(m)}>{`Switch to ${m}`}</Button>
          ))}
        </div>
      )}
      {to && (
        <SwitchDialog to={to} from={appId} onClose={() => setTo(null)}
          onStarted={(id) => { setTo(null); onJob(id) }} />
      )}
      {g.installed_member === appId && <SwitchAliases group={g} onChanged={changed} />}
    </div>
  )
}
