import { useId, type Ref } from 'react'
import { Link } from 'react-router'
import type { Schemas } from '../../../api/client'
import { useApi } from '../../../api/useApi'
import { Badge } from '../../../components/ui/Badge'
import { Input, Select, Toggle } from '../../../components/ui/Field'
import { Errs, Field } from './Field'
import { VPN_CREDS, type Errors, type Row, type VpnDraft } from './model'

const LABELS: Record<string, string> = {
  provider: 'Provider', server_countries: 'Server countries', server_cities: 'Server cities',
  server_hostnames: 'Server hostnames', wireguard_addresses: 'WireGuard addresses',
  endpoint_host: 'Endpoint host', endpoint_ip: 'Endpoint IP', endpoint_port: 'Endpoint port',
  server_public_key: 'Server public key',
  wireguard_private_key: 'WireGuard private key', wireguard_preshared_key: 'WireGuard preshared key',
  openvpn_user: 'OpenVPN user', openvpn_password: 'OpenVPN password', lan_subnets: 'LAN subnets',
}
const TYPES = [{ value: '', label: 'choose' }, { value: 'wireguard', label: 'wireguard' }, { value: 'openvpn', label: 'openvpn' }]
const FAMILIES = [{ value: 'auto', label: 'auto (IPv4 first)' }, { value: 'ipv4', label: 'IPv4' }, { value: 'ipv6', label: 'IPv6' }]

/** The read-only row of an app that cannot use a VPN: `vpn_unsupported` on AppDetail/InstallPreview. */
export function VpnUnsupported({ reason }: { reason: string }) {
  return <p className="muted" data-testid="vpn-unsupported">{`VPN — Can't run behind a VPN: ${reason}`}</p>
}

/**
 * The per-app VPN: an on/off toggle and the state of the one shared tunnel. The tunnel itself is set up
 * on the Shared VPN screen (`PUT /api/vpn`), never per app.
 */
export function VpnFields({ value, stored, errors, onChange, tunnel = false, notes = [], lanRef }: {
  value: VpnDraft
  stored: Row | undefined
  errors: Errors
  onChange: (v: VpnDraft) => void
  tunnel?: boolean
  notes?: readonly string[] // `vpnNotes`: shown under the toggle while the VPN is on
  lanRef?: Ref<HTMLInputElement> // the LAN subnets input, for the form that returns focus to it
}) {
  return tunnel
    ? <TunnelFields value={value} stored={stored} errors={errors} onChange={onChange} lanRef={lanRef} />
    : <AppVpn value={value} errors={errors} onChange={onChange} notes={notes} stored={stored} lanRef={lanRef} />
}

function AppVpn({ value, stored, errors, onChange, notes, lanRef }: {
  value: VpnDraft; stored: Row | undefined; errors: Errors; onChange: (v: VpnDraft) => void; notes: readonly string[]
  lanRef?: Ref<HTMLInputElement>
}) {
  const shared = useApi<Schemas['SharedVpnOut']>('/api/vpn') // the same query the Shared VPN screen reads
  const configured = shared.data ? shared.data.problems.length === 0 : null // unknown while loading or on an error
  const legacy = stored?.legacy_own != null // an old own tunnel's settings: inert, shown only as a fact, never sent back
  return (
    <fieldset className="field-group">
      <legend>VPN</legend>
      <Toggle label="Route through the VPN container" checked={value.enabled}
        onChange={(e) => onChange({ ...value, enabled: e.target.checked })} />
      <Errs errors={errors} at="vpn" />
      <Errs errors={errors} at="vpn.mode" />
      {configured === true && (
        <p className="muted" data-testid="vpn-shared-state">
          This app routes through the shared VPN; the tunnel is set up on the <Link className="inline-link" to="/settings/vpn">Shared VPN</Link> screen.
        </p>
      )}
      {configured === false && (
        <p data-testid="vpn-shared-state">
          <Badge tone="warn" dot>shared VPN not configured — set it up first</Badge>{' '}
          <span className="muted">Turning the VPN on is allowed, but the app has no tunnel until the <Link className="inline-link" to="/settings/vpn">Shared VPN</Link> is set up.</span>
        </p>
      )}
      {value.enabled && (
        <Field label={LABELS.lan_subnets} errors={errors} at="vpn.lan_subnets" help="LAN ranges that skip the VPN">
          <Input value={value.f.lan_subnets} ref={lanRef}
            onChange={(e) => onChange({ ...value, f: { ...value.f, lan_subnets: e.target.value } })} />
        </Field>
      )}
      {legacy && <p className="muted" data-testid="vpn-legacy-own">An old per-app tunnel setup is kept, inert, in this app's stored settings (read-only).</p>}
      {value.enabled && notes.map((n) => <p key={n} className="muted vpn-note">{n}</p>)}
    </fieldset>
  )
}

function TunnelFields({ value, stored, errors, onChange, lanRef }: {
  value: VpnDraft; stored: Row | undefined; errors: Errors; onChange: (v: VpnDraft) => void; lanRef?: Ref<HTMLInputElement>
}) {
  const text = (k: string, help?: string, readOnly = false, ref?: Ref<HTMLInputElement>) => (
    <Field key={k} label={LABELS[k]} errors={errors} at={`vpn.${k}`} help={help}>
      <Input value={value.f[k]} readOnly={readOnly} ref={ref} onChange={(e) => onChange({ ...value, f: { ...value.f, [k]: e.target.value } })} />
    </Field>
  )
  const forwardHelp = useId()
  const custom = value.f.provider.trim() === 'custom'
  const creds: readonly string[] = VPN_CREDS[value.type as keyof typeof VPN_CREDS] ?? []
  const lan = text('lan_subnets', "LAN ranges that may reach every member's web UI through the shared VPN", false, lanRef)
  return (
    <fieldset className="field-group">
      <legend>Tunnel</legend>
      <Errs errors={errors} at="vpn" />
      <div className="field-grid">
          {text('provider')}
          <Field label="Type" errors={errors} at="vpn.type">
            <Select value={value.type} options={TYPES} onChange={(e) => onChange({ ...value, type: e.target.value })} />
          </Field>
          {['server_countries', 'server_cities', 'server_hostnames'].map((k) => text(k))}
          {value.type === 'wireguard' && text('wireguard_addresses')}
          {custom && text('endpoint_host', 'A hostname is resolved on save and before each redeploy; it takes precedence over the endpoint IP when both are set')}
          {custom && value.f.endpoint_host.trim() !== '' && (
            <Field label="Endpoint address family" errors={errors} at="vpn.endpoint_family"
              help="Which address of the host to use; an IPv6 endpoint needs an IPv6 WireGuard address">
              <Select value={value.f.endpoint_family ?? 'auto'} options={FAMILIES}
                onChange={(e) => onChange({ ...value, f: { ...value.f, endpoint_family: e.target.value } })} />
            </Field>
          )}
          {custom && text('endpoint_ip', undefined, value.f.endpoint_host.trim() !== '')}
          {custom && ['endpoint_port', 'server_public_key'].map((k) => text(k))}
          {lan}
          <div className="port-forwarding">
            <Toggle label="Ask the VPN provider to forward a port" checked={value.port_forwarding}
              aria-describedby={forwardHelp} onChange={(e) => onChange({ ...value, port_forwarding: e.target.checked })} />
            <p className="field-help" id={forwardHelp}>
              {"Only some providers forward ports (Private Internet Access, ProtonVPN, PrivateVPN, Perfect Privacy); any other is refused when you save. StackHull sets qBittorrent's listen port to the forwarded port."}
            </p>
            <Errs errors={errors} at="vpn.port_forwarding" />
          </div>
          {creds.map((k) => {
            const set = (stored?.[k] as { set?: boolean } | undefined)?.set === true
            return (
              <Field key={k} label={LABELS[k]} errors={errors} at={`vpn.${k}`} help={set ? 'set' : 'not set'}>
                <Input type="password" autoComplete="off" value={value.creds[k] ?? ''}
                  placeholder={set ? 'set; leave empty to keep' : 'not set'}
                  onChange={(e) => onChange({ ...value, creds: { ...value.creds, [k]: e.target.value } })} />
              </Field>
            )
          })}
      </div>
    </fieldset>
  )
}
