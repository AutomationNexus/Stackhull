/* the app install form's pure helpers, table-driven: errors, the LAN guardrail's refusal, the VPN draft
   and PUT bodies, notes, and the changed-only env body. */
import { expect, test } from 'vitest'
import { ApiError, type Schemas } from '../../../api/client'
import {
  authOf, draftFrom, envBody, exposureOf, extraFrom, fieldErrors, lanConfirmOf, message, PLEX_VPN_NOTE, strings,
  text, tunnelOut, vpnFrom, vpnNotes, vpnOut, words,
} from './model'

const err = (status: number, code: string, detail: Record<string, unknown> | null = null) =>
  new ApiError(status, code, 'it failed', detail)

test('fieldErrors joins each loc with dots and keeps every message; message is the API text', () => {
  expect(fieldErrors(err(422, 'validation', { errors: [
    { loc: ['body', 'vpn', 'provider'], msg: 'choose one' },
    { loc: ['body', 'vpn', 'provider'], msg: 'unknown' },
    { loc: ['body', 'lan_subnets', 0], msg: 'bad subnet' },
  ] }))).toEqual({ 'body.vpn.provider': ['choose one', 'unknown'], 'body.lan_subnets.0': ['bad subnet'] })
  expect(fieldErrors(new Error('x'))).toEqual({})
  expect(message(err(500, 'internal'))).toBe('it failed')
  expect(message(new Error('x'))).toBe('Request failed')
})

test('lanConfirmOf is a question only for a 409 guardrail refusal that names at least one subnet', () => {
  expect(lanConfirmOf(err(409, 'guardrail_confirmation_required', { lan_subnets: ['vpn.lan_subnets[0]', 'vpn.lan_subnets[1]'] })))
    .toEqual(['vpn.lan_subnets[0]', 'vpn.lan_subnets[1]'])
  expect(lanConfirmOf(err(409, 'guardrail_confirmation_required', { lan_subnets: [] }))).toBeNull()
  expect(lanConfirmOf(err(409, 'other', { lan_subnets: ['a'] }))).toBeNull()
  expect(lanConfirmOf(err(422, 'guardrail_confirmation_required', { lan_subnets: ['a'] }))).toBeNull()
  expect(lanConfirmOf(new Error('x'))).toBeNull()
})

test('the tiny readers never invent a type', () => {
  expect(words('a, b  c')).toEqual(['a', 'b', 'c'])
  expect(words('')).toEqual([])
  expect(text('x')).toBe('x')
  expect(text(3)).toBe('')
  expect(strings(['a', 2])).toEqual(['a', '2'])
  expect(strings('a')).toEqual([])
})

test('authOf and exposureOf keep only the three fields the form reads', () => {
  expect(authOf({ mode: 'sso', allowed: ['sso', 'app'], bypass_paths: ['/api/x'], extra: 1 }))
    .toEqual({ mode: 'sso', allowed: ['sso', 'app'], bypass_paths: ['/api/x'] })
  expect(exposureOf({ mode: 'lan', allowed: ['lan'], url: 'http://x' })).toEqual({ mode: 'lan', allowed: ['lan'], url: 'http://x' })
  expect(authOf({})).toEqual({ mode: '', allowed: [], bypass_paths: [] })
})

test('vpnFrom fills every text and list field, and keeps enabled/port_forwarding only when true', () => {
  const stored = {
    enabled: true, type: 'wireguard', provider: 'p', endpoint_port: 51820, server_countries: ['nl', 'de'],
    server_cities: 'amsterdam', port_forwarding: true, legacy_own: { x: 1 },
  }
  const d = vpnFrom(stored)
  expect(d.enabled).toBe(true)
  expect(d.type).toBe('wireguard')
  expect(d.f.endpoint_port).toBe('51820')
  expect(d.f.server_countries).toBe('nl, de')
  expect(d.f.server_cities).toBe('') // a non-list from the API is not invented into a list
  expect(d.f.endpoint_family).toBe('auto')
  expect(d.port_forwarding).toBe(true)
  expect(d.creds).toEqual({})
  expect(vpnFrom(undefined)).toMatchObject({ enabled: false, type: '', port_forwarding: false, f: { endpoint_family: 'auto' } })
})

test('vpnOut sends the toggle and, only while on, the LAN ranges as words', () => {
  const d = vpnFrom({ enabled: true, lan_subnets: ['10.0.0.0/8, 192.168.0.0/16'] })
  expect(vpnOut(d)).toEqual({ enabled: true, lan_subnets: ['10.0.0.0/8', '192.168.0.0/16'] })
  expect(vpnOut({ ...d, enabled: false })).toEqual({ enabled: false })
})

test('tunnelOut trims, numbers the port, words the lists, and sends port_forwarding only when it changed', () => {
  const d = vpnFrom({
    type: 'openvpn', provider: ' p ', endpoint_port: '1194', server_countries: ['nl', 'de'], server_cities: [],
    endpoint_host: 'vpn.example.com', endpoint_family: 'ipv6', port_forwarding: false,
  })
  d.creds.openvpn_user = ' me '
  expect(tunnelOut(d, { port_forwarding: false })).toEqual({
    type: 'openvpn', provider: 'p', endpoint_host: 'vpn.example.com', endpoint_ip: null, endpoint_port: 1194,
    server_public_key: null, server_countries: ['nl', 'de'], server_cities: [], server_hostnames: [],
    lan_subnets: [], wireguard_addresses: [], endpoint_family: 'ipv6', openvpn_user: 'me',
  })
  expect(tunnelOut(d, { port_forwarding: true }).port_forwarding).toBe(false)
  const auto = vpnFrom({ endpoint_host: 'vpn.example.com', endpoint_family: 'auto' })
  expect(tunnelOut(auto).endpoint_family).toBeNull()
  const noHost = vpnFrom({ endpoint_host: '', endpoint_family: 'ipv4' })
  expect(tunnelOut(noHost).endpoint_family).toBeNull()
})

test('vpnNotes names Plex and the held ports other than the LAN web port', () => {
  expect(vpnNotes('plex')).toEqual([PLEX_VPN_NOTE])
  expect(vpnNotes('sonarr', [
    { container: 'main', container_port: 8989, proto: 'tcp' },
    { container: 'main', container_port: 8989, proto: 'tcp' },
    { container: 'main', container_port: 6881, proto: 'tcp' },
    { container: 'side', container_port: 1234, proto: 'udp' },
  ], { mode: 'lan', allowed: [], url: 'http://192.168.1.5:8989' }))
    .toEqual(['Behind the VPN, 6881/tcp take no incoming internet connections unless the VPN provider forwards a port.'])
  expect(vpnNotes('sonarr', [])).toEqual([])
})

test('draftFrom, extraFrom and envBody carry only what changed', () => {
  const specs = [
    { key: 'mode', type: 'enum', default: 'a', label: 'Mode' },
    { key: 'count', type: 'int', default: 1, label: 'Count' },
    { key: 'on', type: 'bool', default: false, label: 'On' },
  ] as unknown as Schemas['SettingOut'][]
  expect(draftFrom(specs, { mode: 'b', count: 2, on: true })).toEqual({ mode: 'b', count: '2', on: true })
  expect(draftFrom(specs, undefined)).toEqual({ mode: null, count: null, on: null })

  expect(extraFrom([{ name: 'A', secret: true, value: 'x' }, { name: 'B', secret: false, value: 3 }]))
    .toEqual([{ name: 'A', secret: true }, { name: 'B', secret: false, value: '3' }])
  expect(extraFrom(null)).toEqual([])

  const was = { mode: 'a', count: null, on: false }
  expect(envBody(specs, was, { ...was, mode: 'c', count: '7' }, [], [], false))
    .toEqual({ settings: { mode: 'c', count: 7 } })
  expect(envBody(specs, was, { ...was, mode: null }, [], [], true)).toEqual({ settings: { mode: null } })

  const extraWas = [{ name: 'A', secret: false, value: 'x' }]
  expect(envBody(specs, was, was, extraWas, [{ name: 'A', secret: true }], true))
    .toEqual({ extra_env: [{ name: 'A', secret: true }] })
  expect(envBody(specs, was, was, extraWas, extraWas, true)).toEqual({})
})
