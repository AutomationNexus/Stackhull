import { useState } from 'react'
import { api, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

/** Settings → App packs (Phase 2): the packs the service loaded at start-up, each pinned to the SHA-256 tree
    digest an operator approved. Adding and trusting a pack is a shell operation (`cs pack add`), so the file
    never travels through the panel; removal is the one mutating action here, and it is re-authenticated. */
export function AppPacks() {
  const list = useApi<Schemas['PacksOut']>('/api/packs')
  const [confirm, setConfirm] = useState<string | null>(null)
  const { error, run } = useAction()
  const remove = (id: string) =>
    run(async () => {
      await api(`/api/packs/${encodeURIComponent(id)}`, { method: 'DELETE' })
      setConfirm(null)
      list.reload()
    })
  const packs = list.data?.packs ?? []
  const problems = list.data?.problems ?? []
  return (
    <div className="stack nu-page">
      <PageHeader title="App packs" summary="App definitions added from a pack an operator trusted. A pack's hooks run as root, so every pack stays pinned to the SHA-256 digest that was approved." />
      {(list.error ?? error) && <p role="alert">{list.error ?? error}</p>}
      {problems.length > 0 && (
        <Panel title="Pack problems">
          <div role="alert">
            <p>These packs did not load. Fix or remove them on the host, then restart the service.</p>
            <ul>
              {problems.map((p) => <li key={p}><code>{p}</code></li>)}
            </ul>
          </div>
        </Panel>
      )}
      <Panel title="Loaded packs" loading={!list.data && !list.error}>
        <ul className="nu-list" aria-label="App packs">
          {packs.map((p) => (
            <li key={p.id} className="nu-row">
              <div className="nu-head">
                <strong className="nu-name">{p.name}</strong>{' '}
                <Badge>{p.version}</Badge>{' '}
                <Badge tone="ok" dot>trusted</Badge>
                {p.min_manager && <span className="muted">{`needs StackHull ${p.min_manager}+`}</span>}
              </div>
              <div className="actions row">
                <Button size="sm" variant="danger" onClick={() => setConfirm(p.id)}>{`Remove ${p.name}`}</Button>
              </div>
              {confirm === p.id && (
                <div className="nu-confirm" role="alertdialog" aria-label={`Remove ${p.name}?`}>
                  <p>{`Remove the pack ${p.name}? Its app definitions leave the store. Removal is refused while one of its apps is installed.`}</p>
                  <div className="actions row">
                    <Button size="sm" variant="danger" onClick={() => void remove(p.id)}>Confirm remove</Button>
                    <Button size="sm" variant="ghost" onClick={() => setConfirm(null)}>Keep</Button>
                  </div>
                </div>
              )}
              {p.description && <p className="muted">{p.description}</p>}
              <p className="muted">{`Apps: ${p.apps.join(', ')}`}</p>
              <p className="muted">
                <code>{p.id}</code>{' '}
                <code title={p.sha256}>{`sha256 ${p.sha256.slice(0, 16)}…`}</code>
              </p>
              <p className="muted"><code>{p.path}</code></p>
            </li>
          ))}
        </ul>
        {list.data && packs.length === 0 && <p className="muted">No app packs loaded.</p>}
      </Panel>
      <Panel title="Adding a pack">
        <p>Packs are installed from a shell on the server, so the file never goes through the panel:</p>
        <pre className="diff" aria-label="Pack commands">{'cs pack add ./mypack\ncs pack list\ncs pack trust mypack\ncs pack remove mypack'}</pre>
        <p className="muted">Adding a pack shows its SHA-256 digest and asks before its hooks may run. Restart the service afterwards to load it: <code>systemctl restart stackhull</code>. The pack format is documented in <code>docs/app-packs.md</code>.</p>
      </Panel>
    </div>
  )
}
