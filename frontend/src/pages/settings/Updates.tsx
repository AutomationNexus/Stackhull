import { useState } from 'react'
import { api, describeError, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { JobView } from '../../components/JobView'
import { Setting } from '../../components/settings/Setting'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Toggle } from '../../components/ui/Field'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Skeleton } from '../../components/ui/Skeleton'
import { Toolbar } from '../../components/ui/Toolbar'
import { fieldErrors, HOLD_NOTE, shortDigest } from '../../components/updates/digest'
import { MajorDialog } from '../../components/updates/MajorDialog'
import { OfferSummary } from '../../components/updates/OfferSummary'
import { applyBody, appOnlyUntested, confirmKind, resultBadge, tagsErrorText, untestedContainers, type ConfirmKind } from '../../components/updates/versions'
import { when } from '../dashboard/format'

type Row = Schemas['UpdateOut']

const GATED: Record<Schemas['GatedOffer']['reason'], string> = { major: 'a major update', unverified: 'the running version is unknown', held: 'held', untested: 'not yet validated by StackHull' }
/** One offer "Apply all" left alone: `sonarr 5.0.0 (a major update)`. */
const skippedText = (g: Schemas['GatedOffer']) => `${g.app} ${g.tag} (${GATED[g.reason]})`
type Policy = Schemas['UpdatesSettingsResponse']
type Plan = Schemas['SafePlanOut']
type ActivityList = Schemas['ActivityList']

/** The profile a row's update policy reads as; only `safe` turns the schedule on. */
const PROFILE_LABEL: Record<string, string> = { pinned: 'pinned', notify: 'notify', safe: 'safe auto', manual: 'manual' }

/** A plan's one-line offer: `sonarr main 4.0.1 → 4.0.2 (patch)`. */
const entryText = (e: Plan['entries'][number]) =>
  `${e.app} ${e.container} ${e.current} → ${e.target}${e.bump ? ` (${e.bump})` : ''}`

/** One activity row's detail, short enough for a list line; nested values are JSON, long text is clipped. */
function shortDetail(detail: Record<string, unknown>): string {
  const parts = Object.entries(detail)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
  const text = parts.join(', ')
  if (!text) return ''
  return ` — ${text.length > 100 ? `${text.slice(0, 97)}…` : text}`
}

export function Updates() {
  const policy = useApi<Policy>('/api/settings/updates')
  const rows = useApi<Row[]>('/api/updates')
  const activity = useApi<ActivityList>('/api/activity?action=update.%2A&limit=20')
  const [jobs, setJobs] = useState<number[]>([])
  const [ended, setEnded] = useState<number[]>([])
  const [note, setNote] = useState<string | null>(null)
  const [plan, setPlan] = useState<Plan | null>(null)
  const [planError, setPlanError] = useState<string | null>(null)
  const [planBusy, setPlanBusy] = useState(false)
  const { error, run } = useAction()
  const running = jobs.some((j) => !ended.includes(j))

  const start = (ids: number[], gated: Schemas['GatedOffer'][] = [], warning?: string | null) => {
    const left = gated.length ? `Not applied, apply by hand: ${gated.map(skippedText).join('; ')}.` : ''
    setNote([ids.length ? '' : 'Nothing to update.', left, warning ? `Warning: ${warning.replace(/\.$/, '')}.` : ''].filter(Boolean).join(' ') || null); setJobs(ids); setEnded([])
  }
  const check = () => run(async () => start([(await post<Schemas['JobAccepted']>('/api/updates/check')).job_id]))
  const apply = (body: { app: string; allow_major?: true; allow_untested?: true } | { all: true }) =>
    run(async () => { const out = await post<Schemas['ApplyAccepted']>('/api/updates/apply', body); start(out.job_ids, out.skipped ?? [], out.warning) })
  const mutate = (path: string, method: 'POST' | 'DELETE', body?: { tag: string }) =>
    run(async () => { await api(path, { method, body }); rows.reload() })
  const closePreview = () => { setPlan(null); setPlanError(null) }
  /** What "apply all safe" would take right now, previewed before anything is queued. */
  const preview = () => {
    closePreview()
    setPlanBusy(true)
    api<Plan>('/api/updates/plan')
      .then(setPlan)
      .catch((e: unknown) => setPlanError(describeError(e)))
      .finally(() => setPlanBusy(false))
  }
  const applySafe = () => run(async () => {
    const out = await post<Schemas['ApplyAccepted']>('/api/updates/apply', { all: true, safe: true })
    closePreview()
    start(out.job_ids, out.skipped ?? [], out.warning)
  })

  const err = policy.error ?? rows.error ?? error
  return (
    <div className="stack nu-page">
      <PageHeader title="Updates" summary="Image updates for the installed apps, and the policy that checks and applies them." />
      {err && <p role="alert">{err}</p>}
      <Panel title="Available updates">
        <Toolbar label="Update actions">
          <Button disabled={running} onClick={() => void check()}>Check now</Button>
          <Button disabled={running || planBusy} busy={planBusy} onClick={preview}>Apply all safe…</Button>
          <Button variant="primary" disabled={running} onClick={() => void apply({ all: true })}>Apply all</Button>
        </Toolbar>
        {note && <p role="status">{note}</p>}
        {!rows.data && !rows.error ? <Skeleton lines={3} /> : (
          <ul className="nu-list" aria-label="Updates">
            {byApp(rows.data ?? []).map((r, i, all) => (
              <UpdateRow key={`${r.app}/${r.container}`} r={r} running={running}
                first={all.findIndex((x) => x.app === r.app) === i}
                appCanApply={all.some((x) => x.app === r.app && offered(x))}
                confirmAs={confirmKind(all.filter((x) => x.app === r.app))}
                onlyUntested={appOnlyUntested(all.filter((x) => x.app === r.app))}
                untested={untestedContainers(all.filter((x) => x.app === r.app))}
                showUnhold={all.findIndex((x) => x.app === r.app && x.held_tag) === i}
                onApply={(kind) => void apply(applyBody(r.app, kind))}
                onSkip={(tag) => void mutate(`/api/updates/${r.app}/skip`, 'POST', { tag })}
                onHold={(tag) => void mutate(`/api/updates/${r.app}/hold`, 'POST', { tag })}
                onUnhold={() => void mutate(`/api/updates/${r.app}/hold`, 'DELETE')} />
            ))}
          </ul>
        )}
        {rows.data?.length === 0 && <p className="muted">No update checks yet.</p>}
        {jobs.map((j) => (
          <JobView key={j} jobId={j} onEnd={() => { setEnded((e) => [...e, j]); rows.reload() }} />
        ))}
        {(plan || planError) && (
          <Panel title="Apply all safe" actions={<Button size="sm" variant="ghost" onClick={closePreview}>Cancel</Button>}>
            {planError
              ? <p role="alert">{planError}</p>
              : plan && (plan.entries.length === 0
                ? <p className="muted">Nothing is safe to apply right now.</p>
                : (
                  <>
                    <ul className="nu-list" aria-label="Safe updates">
                      {plan.entries.map((e) => (
                        <li className="nu-row" key={`${e.app}/${e.container}`}><p>{entryText(e)}</p></li>
                      ))}
                    </ul>
                    <p role="status">{`${plan.entries.length} safe update${plan.entries.length === 1 ? '' : 's'} ready to apply.`}</p>
                    {plan.gated.length > 0 && <p>{`Left for a manual apply: ${plan.gated.map(skippedText).join('; ')}.`}</p>}
                    <div className="actions row">
                      <Button variant="primary" disabled={running} onClick={() => void applySafe()}>
                        {`Apply ${plan.entries.length} safe update${plan.entries.length === 1 ? '' : 's'}`}
                      </Button>
                    </div>
                  </>
                ))}
          </Panel>
        )}
      </Panel>
      {policy.data
        ? <PolicyForm p={policy.data} onSaved={policy.reload} />
        : !policy.error && <Panel title="Policy" loading>{null}</Panel>}
      <Panel title="Recent update activity">
        {activity.error
          ? <p role="alert">{activity.error}</p>
          : !activity.data
            ? <Skeleton lines={2} />
            : activity.data.items.length === 0
              ? <p className="muted">No update activity yet.</p>
              : (
                <ul className="nu-list" aria-label="Recent update activity">
                  {activity.data.items.map((i) => (
                    <li className="nu-row" key={i.id}>
                      <p className="nu-meta">{`${when(i.ts)} · ${i.action} · ${i.target ?? ''}${shortDetail(i.detail)}`}</p>
                    </li>
                  ))}
                </ul>
              )}
      </Panel>
    </div>
  )
}

/** Whether the row has something an Apply would move. */
const offered = (r: Row) => !!(r.available_digest || r.available_tag || r.untested_tag)

/** Rows grouped by app (first appearance order), the app's own container first and its helpers after it. */
function byApp(rows: Row[]): Row[] {
  const apps = [...new Set(rows.map((r) => r.app))]
  return apps.flatMap((a) => rows.filter((r) => r.app === a).sort((x, y) => Number(x.sidecar) - Number(y.sidecar)))
}

/** One container's update state: the image, the digest change, the last check and the hold. Apply is per app, so
    only the app's first row carries it, labelled as the app; a supporting container is marked and has none. */
function UpdateRow({ r, first, appCanApply, running, confirmAs, onlyUntested, untested, showUnhold, onApply, onSkip, onHold, onUnhold }: {
  r: Row; running: boolean
  /** The app's first row: the one that carries its single Apply control. */
  first: boolean
  /** Any container of the app has an offer. */
  appCanApply: boolean
  /** App-level: apply is per app, so any sibling container's major (or unverified/untested move) asks first. */
  confirmAs: ConfirmKind | null
  /** The app's only offer is untested: say so on the button, not just in the summary. */
  onlyUntested: boolean
  /** The containers an `allow_untested` acknowledgement would move. */
  untested: string[]
  /** Unhold clears the whole app, so only the app's first held row offers it. */
  showUnhold: boolean
  onApply: (kind: ConfirmKind) => void
  onSkip: (tag: string) => void
  onHold: (tag: string) => void
  onUnhold: () => void
}) {
  const [confirm, setConfirm] = useState(false)
  const offer = r.available_tag
  const info = tagsErrorText(r.tags_error)
  const canApply = !!(r.available_digest || offer || r.untested_tag)
  const name = `${r.app} ${r.container}`
  const badge = resultBadge(r)
  return (
    <li className="nu-row" aria-label={name} data-available={canApply ? true : undefined}>
      <div className="nu-head">
        <strong className="nu-name">{r.sidecar ? `${r.app} / ${r.container}` : r.app}</strong>
        {r.sidecar && <Badge>supporting container</Badge>}
        {badge && <Badge tone={canApply ? 'info' : undefined}>{badge}</Badge>}
        <Badge tone={r.auto_update_effective ? 'ok' : undefined} dot>{`auto-update ${r.auto_update_effective ? 'on' : 'off'}`}</Badge>
        <Badge tone={r.profile === 'safe' ? 'ok' : undefined}>{PROFILE_LABEL[r.profile] ?? r.profile}</Badge>
        {first && (
          <Button size="sm" className="nu-end" disabled={running || !appCanApply}
            onClick={() => (confirmAs ? setConfirm(true) : onApply([]))}>{onlyUntested ? 'Update (not validated)' : `Apply ${r.app}`}</Button>
        )}
      </div>
      <OfferSummary r={r} />
      <p className="nu-digest">{`${r.image}:${r.tag}, current ${shortDigest(r.current_digest)}, available ${shortDigest(r.available_digest)}`}</p>
      <p className="nu-meta muted">
        {`checked ${r.checked_at ?? 'never'}`}
        {r.follows_release && ', follows the manager release'}
      </p>
      {info && <p className="nu-meta muted">{info}</p>}
      {r.held_digest && <p className="nu-meta nu-held">{HOLD_NOTE}</p>}
      {(offer || showUnhold) && (
        <div className="actions row">
          {offer && <Button size="sm" disabled={running} onClick={() => onSkip(offer)}>{`Skip this version of ${name}`}</Button>}
          {offer && !r.held_tag && <Button size="sm" disabled={running} onClick={() => onHold(offer)}>{`Hold ${name}`}</Button>}
          {showUnhold && <Button size="sm" disabled={running} onClick={onUnhold}>{`Unhold ${r.app}`}</Button>}
        </div>
      )}
      {confirm && <MajorDialog name={name} kind={confirmAs ?? ['major']} untested={untested} notesUrl={r.release_notes_url} onCancel={() => setConfirm(false)} onConfirm={() => { setConfirm(false); onApply(confirmAs ?? []) }} />}
    </li>
  )
}

function PolicyForm({ p, onSaved }: { p: Policy; onSaved: () => void }) {
  const v = p.values
  const [d, setD] = useState({
    schedule: v.schedule ?? '', window: v.window ?? '', health_timeout: v.health_timeout?.toString() ?? '', notify: v.notify_only_default,
  })
  const [saved, setSaved] = useState(false)
  const [fields, setFields] = useState<Record<string, string>>({})
  const { error, run } = useAction()
  const why = p.read_only_reasons
  const set = (k: keyof typeof d, x: string | boolean) => { setSaved(false); setD({ ...d, [k]: x }) }
  const save = async () => {
    setFields({})
    const all = {
      schedule: d.schedule.trim() || null, window: d.window.trim() || null,
      health_timeout: d.health_timeout.trim() ? Number(d.health_timeout) : null, notify_only_default: d.notify,
    }
    const patch = Object.fromEntries(Object.entries(all).filter(([k]) => !p.read_only.includes(k)))
    await run(async () => {
      try {
        await api('/api/settings/updates', { method: 'PUT', body: patch })
      } catch (e) {
        setFields(fieldErrors(e))
        throw e
      }
      setSaved(true)
      onSaved()
    })
  }
  const bad = (k: string) => fields[k] && <small className="field-error" role="alert">{fields[k]}</small>
  return (
    <Panel title="Policy">
      <form className="nu-form" aria-label="Update policy" onSubmit={(e) => { e.preventDefault(); void save() }}>
        <Setting label="Check schedule (for example 6h or 30m; empty is off)" value={d.schedule} reason={why.schedule} onChange={(x) => set('schedule', x)} />
        {bad('schedule')}
        <Setting label="Update window (HH:MM-HH:MM, host-local)" value={d.window} reason={why.window} onChange={(x) => set('window', x)} />
        {bad('window')}
        <Setting label="Health timeout (seconds)" type="number" min="1" value={d.health_timeout} reason={why.health_timeout} onChange={(x) => set('health_timeout', x)} />
        {bad('health_timeout')}
        <div className="field">
          <Toggle label="Notify only by default" checked={d.notify} disabled={'notify_only_default' in why}
            onChange={(e) => set('notify', e.target.checked)} />
          <p className="field-help">On (the default): newly installed apps start with auto-update off, so you are only notified. Turn it on per app.</p>
          {why.notify_only_default && <p className="field-help">{why.notify_only_default}</p>}
        </div>
        <div className="save-bar">
          {error && <p role="alert">{error}</p>}
          {saved && <p role="status">Saved.</p>}
          <Button type="submit" variant="primary">Save</Button>
        </div>
      </form>
    </Panel>
  )
}
