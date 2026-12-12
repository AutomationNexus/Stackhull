import { useState } from 'react'
import { api, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { ChannelForm } from '../../components/notifications/ChannelForm'
import { ChannelRow } from '../../components/notifications/ChannelRow'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'

type Channel = Schemas['ChannelOut']

/**
 * Settings → Notifications: the channels as compact rows and the add/edit form in its own
 * Panel. Secrets are write-only: the API only says whether one is stored.
 */
export function Notifications() {
  const list = useApi<Channel[]>('/api/notifications/channels')
  const catalogue = useApi<Schemas['EventOut'][]>('/api/notifications/events')
  const [editing, setEditing] = useState<Channel | 'new' | null>(null)
  const [confirm, setConfirm] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, { text: string, failed: boolean }>>({})
  const { error, run } = useAction()

  const test = (c: Channel) =>
    run(async () => {
      const r = await post<Schemas['SendOut']>(`/api/notifications/channels/${c.id}/test`)
      const text = r.ok ? 'Test sent' : `Test failed: ${r.error_class ?? 'error'}${r.status ? ` (${r.status})` : ''}`
      setResults((cur) => ({ ...cur, [c.id]: { text, failed: !r.ok } }))
      list.reload()
    })

  const flip = (c: Channel) =>
    run(async () => {
      await api(`/api/notifications/channels/${c.id}`, {
        method: 'PUT',
        body: { kind: c.kind, config: c.config, events: c.events, enabled: !c.enabled, secrets: {} },
      })
      list.reload()
    })

  const remove = (c: Channel) =>
    run(async () => {
      await api(`/api/notifications/channels/${c.id}`, { method: 'DELETE' })
      setConfirm(null)
      list.reload()
    })

  const loadError = list.error ?? catalogue.error
  return (
    <div className="stack nu-page">
      <PageHeader
        title="Notifications"
        summary="Where the panel sends its events, and which events each channel gets."
        actions={editing === null && catalogue.data && (
          <Button variant="primary" onClick={() => setEditing('new')}>Add channel</Button>
        )}
      />
      {loadError && <p role="alert">{loadError}</p>}
      {error && <p role="alert">{error}</p>}
      <Panel title="Channels" loading={!list.data && !list.error}>
        <ul className="nu-list" aria-label="Channels">
          {list.data?.map((c) => (
            <ChannelRow key={c.id} channel={c} result={results[c.id]} confirming={confirm === c.id}
              onFlip={() => void flip(c)} onEdit={() => setEditing(c)} onTest={() => void test(c)}
              onAsk={() => setConfirm(c.id)} onDelete={() => void remove(c)} onKeep={() => setConfirm(null)} />
          ))}
        </ul>
        {list.data?.length === 0 && <p className="muted">No channels yet.</p>}
      </Panel>
      {editing !== null && catalogue.data && (
        <Panel title={editing === 'new' ? 'New channel' : `Channel ${editing.id}`}>
          <ChannelForm
            key={editing === 'new' ? 'new' : editing.id}
            channel={editing === 'new' ? null : editing}
            events={catalogue.data}
            onSaved={() => { setEditing(null); list.reload() }}
            onCancel={() => setEditing(null)}
          />
        </Panel>
      )}
    </div>
  )
}
