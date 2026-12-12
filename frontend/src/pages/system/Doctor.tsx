/* System → Doctor: `POST /api/system/doctor` shown as it is. The checks are grouped by
   id prefix, one Table per group; every key renders through the same row, nothing is special-cased per key
   except the drift check's structured app list. A hint that is a `cs …` command is text to copy, never a button. */
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { post, safeNext, type Schemas } from '../../api/client'
import { Badge, type Tone } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Table, type Column } from '../../components/ui/Table'

type Check = Schemas['CheckOut']

const TONE: Record<Check['status'], Tone> = { ok: 'ok', warn: 'warn', fail: 'fail' }

/** A hint that is a `cs ...` command is shown as text to copy, never as a button. */
const isCommand = (hint: string) => /^cs [a-z]/.test(hint)

/** A server-supplied "fix it" target passes the same gate as any other address: a plain in-app path, or none. */
const fixTo = (c: Check) => (typeof c.link === 'string' && safeNext(c.link) === c.link ? c.link : null)

/** The apps with drift, from the check's structured data (never parsed from the summary). */
const driftApps = (c: Check): string[] => Object.keys((c.data.apps as Record<string, string[]> | undefined) ?? {}).sort()

const prefixOf = (c: Check) => c.id.split('.')[0]
/** Panel titles for the known check-id prefixes; an unknown prefix falls back to its id with a capital. */
const GROUP_LABEL: Record<string, string> = {
  os: 'OS', net: 'Network', dns: 'DNS', vpn: 'VPN', auth: 'Auth', apps: 'Apps', docker: 'Docker',
  ipv6: 'IPv6', backups: 'Backups', backup: 'Backups', storage: 'Storage', certs: 'Certificates',
  updates: 'Updates', stats: 'Stats', config: 'Config', security: 'Security',
}
const groupLabel = (prefix: string) => GROUP_LABEL[prefix] ?? prefix.charAt(0).toUpperCase() + prefix.slice(1)

const COLUMNS: Column<Check>[] = [
  { key: 'status', label: 'Status', render: (c) => <Badge tone={TONE[c.status] ?? 'info'} dot>{c.status}</Badge> },
  { key: 'id', label: 'Check', render: (c) => <code>{c.id}</code> },
  {
    key: 'summary',
    label: 'Message',
    render: (c) => (
      <span className="doctor-msg">
        {c.summary}
        {c.id === 'apps.drift' && driftApps(c).map((a) => <span key={a}> <Link to={`/apps/${a}`}>{a}</Link></span>)}
      </span>
    ),
  },
  {
    key: 'hint',
    label: 'Hint',
    render: (c) => c.hint && (
      <span className="doctor-hint">{isCommand(c.hint) ? <>Run: <code>{c.hint}</code></> : c.hint}</span>
    ),
  },
  {
    key: 'fix',
    label: 'Fix',
    render: (c) => {
      const to = fixTo(c)
      return to ? <Link to={to}>Fix it</Link> : null
    },
  },
]

/** Run `POST /api/system/doctor` and show one row per check, grouped by id prefix. */
export function Doctor() {
  const [doc, setDoc] = useState<Schemas['Doctor'] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [tick, setTick] = useState(0)
  const [pending, setPending] = useState(0) // the tick whose answer has not arrived yet
  useEffect(() => {
    let live = true
    post<Schemas['Doctor']>('/api/system/doctor')
      .then((d) => live && (setDoc(d), setError(null)))
      .catch((e: Error) => live && setError(e.message))
      .finally(() => live && setPending(tick + 1))
    return () => {
      live = false
    }
  }, [tick])
  const busy = pending <= tick
  const groups = new Map<string, Check[]>()
  for (const c of doc?.checks ?? []) groups.set(prefixOf(c), [...(groups.get(prefixOf(c)) ?? []), c])
  return (
    <div className="stack system-ops">
      <PageHeader
        title="Doctor"
        summary={doc ? `${doc.checks.length} checks: ${doc.summary.ok} ok, ${doc.summary.warn} warn, ${doc.summary.fail} fail` : 'Checks the host and the install.'}
        actions={<Button busy={busy} onClick={() => setTick((t) => t + 1)}>Run again</Button>}
      />
      {error && <p role="alert">{error}</p>}
      {!doc && !error && <Panel title="Checks" loading>{null}</Panel>}
      {[...groups].map(([prefix, rows]) => (
        <Panel key={prefix} title={groupLabel(prefix)}>
          <Table columns={COLUMNS} rows={rows} rowKey={(c) => c.id} />
        </Panel>
      ))}
    </div>
  )
}
