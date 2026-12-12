import { api } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { Toggle } from '../ui/Field'
import { Panel } from '../ui/Panel'

/** the LAN rewrites switch. Off by default; on, AdGuard answers only clients inside the host's LAN subnet. */
export function LanRewrites() {
  const settings = useApi<{ lan_rewrites: boolean }>('/api/settings/dns')
  const { error, run } = useAction()
  const set = (lan_rewrites: boolean) =>
    run(async () => {
      await api('/api/settings/dns', { method: 'PUT', body: { lan_rewrites } })
      settings.reload()
    })
  return (
    <Panel title="LAN rewrites" loading={!settings.data && !settings.error}>
      <div className="stack">
        <Toggle label="LAN rewrites" checked={settings.data?.lan_rewrites ?? false} disabled={!settings.data}
          onChange={(ev) => void set(ev.target.checked)} />
        <p className="muted">
          AdGuard answers LAN clients with this host&apos;s LAN address. Only clients in the host&apos;s LAN subnet get
          it; remote AdGuard clients (DoT, DoQ, DoH) keep the public answers.
        </p>
        {settings.error && <p role="alert">{settings.error}</p>}
        {error && <p role="alert">{error}</p>}
      </div>
    </Panel>
  )
}
