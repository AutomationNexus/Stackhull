/* Logs: the daemon journal and any installed app's containers in one explorer. One EventSource at a
   time: the stream is keyed by every control that shapes its address, so a change closes the old connection and
   opens a fresh one from an empty log (the same pattern as an app's Logs tab). */
import { useCallback, useEffect, useId, useMemo, useState, type KeyboardEvent } from 'react'
import type { Schemas } from '../api/client'
import { useApi } from '../api/useApi'
import { Button } from '../components/ui/Button'
import { Input, Select } from '../components/ui/Field'
import { LogView } from '../components/ui/LogView'
import { PageHeader } from '../components/ui/PageHeader'
import { Segmented, Toolbar } from '../components/ui/Toolbar'
import { useLogStream, type LogKind } from '../hooks/useLogStream'
import { downloadLog, utcStamp } from '../lib/download'
import { MAX_LINES, SINCE, TAILS, streamQuery, whyClosed } from '../lib/logs'
import { ContainerPicker } from './apps/ContainerPicker'
import { containerKeys } from './apps/containers'

type Source = 'daemon' | 'app'
const SOURCES = [['daemon', 'Daemon'], ['app', 'App']] as const
const MAIN = ['main']
const GREP_MAX = 200 // the API's own bound on the filter

/**
 * Reads one app's detail and reports its container keys to the page; renders nothing. It is mounted only while
 * the App source is open, so the detail is fetched only then. A detail that cannot be read reports `main` alone,
 * which is what the stream asked for before the detail was known, so a failed read never blocks the log.
 */
function AppKeys({ id, onKeys }: { id: string; onKeys: (id: string, keys: string[]) => void }) {
  const { data, error } = useApi<Schemas['AppDetail']>(`/api/apps/${encodeURIComponent(id)}`)
  const keys = useMemo(() => (data ? containerKeys(data) : error !== undefined ? MAIN : undefined), [data, error])
  useEffect(() => {
    if (keys) onKeys(id, keys)
  }, [id, keys, onKeys])
  return null
}

/** One stream; the page re-keys it per address, so any control change starts from an empty log. */
function Stream({ kind, base, query, label, stem, paused }: {
  kind: LogKind; base: string; query: string; label: string; stem: string; paused: boolean
}) {
  const { lines, dropped, ended, problem, reconnecting } = useLogStream(`${base}${query}`, {
    cap: MAX_LINES, paused, kind, probe: () => whyClosed(base),
  })
  // The name carries the moment of the click, not of the last render: the stream may have been open for hours.
  const download = () => downloadLog(`${stem}-${utcStamp()}.log`, lines)
  return (
    <>
      {problem && <p role="alert">{problem}</p>}
      {reconnecting && <p role="status">Connection lost. Reconnecting...</p>}
      <LogView
        lines={lines}
        dropped={dropped}
        label={label}
        empty={ended || problem ? 'No output.' : 'Waiting for output...'}
        onDownload={download}
      />
      {ended && <p role="status">End of log.</p>}
    </>
  )
}

export function Logs() {
  const [source, setSource] = useState<Source>('daemon')
  const [tail, setTail] = useState(200)
  const [since, setSince] = useState('')
  const [draft, setDraft] = useState('') // what is typed; it reaches the address only on Enter or blur
  const [grep, setGrep] = useState('')
  const [paused, setPaused] = useState(false)
  const [appId, setAppId] = useState<string>()
  const [container, setContainer] = useState('main') // the operator's choice; `shown` is what the app can serve
  const [keysOf, setKeysOf] = useState<Record<string, string[]>>({}) // container keys per app, once read
  const help = useId()
  const list = useApi<Schemas['AppList']>('/api/apps?installed=true')
  const installed = list.data?.apps ?? []
  const app = installed.some((a) => a.id === appId) ? appId : installed[0]?.id
  const keys = app ? keysOf[app] : undefined
  // One value for the picker and the stream: the choice when this app has it, else its first container.
  const shown = keys ? (keys.includes(container) ? container : keys[0]) : undefined
  const learn = useCallback((id: string, found: string[]) => {
    setKeysOf((all) => (JSON.stringify(all[id]) === JSON.stringify(found) ? all : { ...all, [id]: found }))
  }, [])

  const commit = () => setGrep(draft)
  const onFilterKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') commit()
  }
  const chooseApp = (id: string) => {
    setAppId(id)
    setContainer('main') // a container of the old app means nothing to the new one
  }

  const query = streamQuery({ tail, since, grep })
  const daemon = source === 'daemon'

  return (
    <div className="logs-page">
      <PageHeader title="Logs" summary="The daemon journal, or the containers of any installed app." />
      <Toolbar label="Log controls">
        <Segmented label="Source" value={source} options={SOURCES} onChange={setSource} />
        {!daemon && installed.length > 0 && app && (
          <>
            <label className="inline-field">App
              <Select value={app} options={installed.map((a) => ({ value: a.id, label: a.name }))}
                onChange={(e) => chooseApp(e.target.value)} />
            </label>
            {keys && shown && <ContainerPicker keys={keys} value={shown} onChange={setContainer} />}
          </>
        )}
        <label className="inline-field">Tail
          <Select value={String(tail)} options={TAILS} onChange={(e) => setTail(Number(e.target.value))} />
        </label>
        <label className="inline-field">Since
          <Select value={since} options={SINCE} onChange={(e) => setSince(e.target.value)} />
        </label>
        <label className="inline-field grep-field">Server filter
          <Input type="text" value={draft} maxLength={GREP_MAX} spellCheck={false} autoComplete="off"
            aria-describedby={help} onChange={(e) => setDraft(e.target.value)} onKeyDown={onFilterKey} onBlur={commit} />
        </label>
        <span className="spacer" />
        <Button size="sm" aria-pressed={paused} onClick={() => setPaused((p) => !p)}>
          {paused ? 'Resume' : 'Pause'}
        </Button>
      </Toolbar>
      <p className="field-help" id={help}>Plain text, matched after redaction. The filter restarts the stream and is never logged.</p>
      {paused && <p role="status">Paused: new lines are held and shown when you resume.</p>}

      {daemon && (
        <Stream key={`daemon|${String(tail)}|${since}|${grep}`} kind="daemon" base="/api/system/logs?source=daemon"
          query={query} label="Log of daemon" stem="daemon" paused={paused} />
      )}
      {!daemon && list.error && <p role="alert">{list.error}</p>}
      {!daemon && !list.error && list.loading && <p>Loading apps...</p>}
      {!daemon && !list.error && !list.loading && !app && (
        <p role="status">No app is installed. Install one from the Store to read its logs.</p>
      )}
      {!daemon && app && <AppKeys id={app} onKeys={learn} />}
      {!daemon && app && !keys && <p>Loading containers...</p>}
      {!daemon && app && keys && shown && (
        <Stream key={`app|${app}|${shown}|${String(tail)}|${since}|${grep}`}
          kind="app" base={`/api/apps/${encodeURIComponent(app)}/logs?container=${encodeURIComponent(shown)}`}
          query={query} label={`Log of ${shown}`} stem={`${app}-${shown}`} paused={paused} />
      )}
    </div>
  )
}
