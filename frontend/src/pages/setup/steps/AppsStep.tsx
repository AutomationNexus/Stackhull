/* The wizard's Apps step: one fieldset per stack, titled by the stack and in stack order, with
   the stack's core apps ticked the first time the step renders and its exclusive members (the desk servers) as a
   radio set. `/api/stacks` sits behind the same admin session as `/api/apps`, which this step already needs, so
   it is reachable here; if the read fails the legend falls back to the group id and nothing is pre-ticked.
   With no domain an app that needs one is disabled with that reason and a button to the domain step, and
   it is never sent: a pick left over from before the domain was dropped is filtered out. A row whose LAN
   port puts something at risk shows the server's warning, and Continue keeps the ticked ones as `acknowledge` for the
   install (the server refuses a risky LAN install without it). */
import { useId, useState } from 'react'
import type { Schemas } from '../../../api/client'
import { useApi } from '../../../api/useApi'
import { NEEDS_DOMAIN, acceptNote, riskLines, type Risky } from '../../../components/exposure'
import { StackChecklist } from '../../../components/StackChecklist'
import { corePicks, needDomain, warned } from '../../../components/stackPicks'
import { Button } from '../../../components/ui/Button'
import { groupApps, inStackOrder } from '../../store/groups'
import { put, type StepProps } from '../steps'

export function AppsStep({ shared, onDone, onBack, goToStep }: StepProps) {
  const uid = useId()
  const apps = useApi<Schemas['AppList']>('/api/apps?installed=false')
  const stacks = useApi<Schemas['StackList']>('/api/stacks')
  const [edited, setEdited] = useState<string[] | null>(null)

  const stackList = stacks.data?.stacks
  const ready = Boolean(apps.data) && Boolean(stacks.data ?? stacks.error)
  // the first visit starts with the core apps; a later visit, or an empty choice made on purpose, starts as it was left
  const earlier = shared.appsChosen === true || shared.apps.length > 0
  const wanted = edited ?? (earlier ? shared.apps : (stackList ?? []).flatMap(corePicks))
  const blocked = new Set([...needDomain(stackList ?? []), ...(apps.data?.apps ?? []).filter((a) => a.needs_domain).map((a) => a.id)])
  const picked = wanted.filter((id) => !blocked.has(id))
  // the apps whose row shows a warning (a LAN port, or a domain with no sign-in in front): a stack member through the checklist, any other app through its own row
  const groups = ready ? inStackOrder(groupApps(apps.data?.apps), stackList) : []
  const shown = groups.flatMap(([group, list]): (Risky & { id: string; name: string })[] => {
    const info = stackList?.find((s) => s.id === group)
    return info ? info.members.filter(warned) : list.filter((a) => !a.needs_domain && riskLines(a).length > 0)
  })
  const accepted = shown.filter((a) => picked.includes(a.id))
  // the domain step is the one before this one; `goToStep` is the wizard's, and the step before is the fallback
  const domainLink = (m: { name: string }) => (
    <Button size="sm" variant="ghost" aria-label={`Set a domain for ${m.name}`} onClick={() => (goToStep ? goToStep('domain-certs') : onBack())}>
      Set a domain
    </Button>
  )

  // what describes a plain row's box: the reason it is disabled, or its warning lines
  const describe = (a: Risky & { id: string; needs_domain?: boolean }) =>
    (a.needs_domain ? [`${uid}-${a.id}`] : riskLines(a).map((w) => `${uid}-${a.id}-${w.code}`)).join(' ') || undefined

  return (
    <form onSubmit={(e) => {
      e.preventDefault()
      put(shared, { apps: picked, acknowledge: accepted.map((a) => a.id), appsChosen: true })
      onDone()
    }}>
      {apps.error && <p role="alert">{apps.error}</p>}
      {!ready && !apps.error && <p className="loading">Loading...</p>}
      {groups.map(([group, list]) => {
        const info = stackList?.find((s) => s.id === group)
        return info ? (
          <StackChecklist key={group} stack={info} value={picked} onChange={setEdited} legend={info.title} prefix={info.title}
            domainLink={domainLink} />
        ) : (
          <fieldset key={group} className="app-picker">
            <legend>{group}</legend>
            {list.map((a) => (
              <div key={a.id} className="app-row">
                <label>
                  <input
                    type="checkbox"
                    checked={picked.includes(a.id)}
                    disabled={a.needs_domain}
                    aria-describedby={describe(a)}
                    onChange={(e) => setEdited(e.target.checked ? [...picked, a.id] : picked.filter((x) => x !== a.id))}
                  />
                  {a.name}
                </label>
                {a.needs_domain && <small id={`${uid}-${a.id}`} className="muted app-where">{NEEDS_DOMAIN}</small>}
                {a.needs_domain && domainLink(a)}
                {!a.needs_domain && riskLines(a).map((w) => (
                  <small key={w.code} id={`${uid}-${a.id}-${w.code}`} role="note" className="app-row-warn">{w.text}</small>
                ))}
              </div>
            ))}
          </fieldset>
        )
      })}
      {accepted.length > 0 && <p className="muted">{acceptNote(accepted.map((a) => a.name), accepted.flatMap(riskLines).length)}</p>}
      <p className="muted">Pick none to install apps later from the store.</p>
      <div className="actions setup-foot">
        <Button onClick={onBack}>Back</Button>
        <Button type="submit" variant="primary">Continue</Button>
      </div>
    </form>
  )
}
