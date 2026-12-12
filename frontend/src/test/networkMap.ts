/* Fixtures for the network map tests: a complete `GET /api/network/map` document that every test
   narrows or breaks on purpose. Synthetic only: RFC 1918 and documentation addresses, example names. */
import type { Schemas } from '../api/client'

export type MapDoc = Schemas['NetworkMapOut']
export type MapApp = Schemas['MapApp']
export type MapPort = Schemas['MapPort']
export type MapMembership = Schemas['MapMembership']

export const MAP_URL = 'GET /api/network/map'
export const SEGMENT_URL = 'POST /api/network/segment'

export function mapPort(over: Partial<MapPort> = {}): MapPort {
  return {
    container: 'sonarr', container_port: 8989, proto: 'tcp', family: 'v4', host_ip: '192.0.2.10', host_port: 8989,
    wildcard: false, p2p: false, ...over,
  }
}

export function membership(over: Partial<MapMembership> = {}): MapMembership {
  return { network: 'cs-media', via: 'home', live: false, provider: null, grant_id: null, expires_at: null, seconds_left: null, ...over }
}

export function mapApp(over: Partial<MapApp> = {}): MapApp {
  return {
    id: 'sonarr', stack: 'media', exposure: 'lan', home: 'cs-media', segment: 'segmented', vpn: false,
    memberships: [membership()], ports: [mapPort()], wildcard_published: false, publish_legacy: false, ...over,
  }
}

/** A healthy host: two stack networks, two apps, nothing to retry, no grants, no VPN. */
export function mapDoc(over: Partial<MapDoc> = {}): MapDoc {
  return {
    generated_at: '2026-01-01T12:00:00Z',
    core: 'stackhull',
    phase: 'done',
    networks: [
      { name: 'stackhull', kind: 'core', stack: null, v4_subnet: '172.29.0.0/24', v6_subnet: null, home_apps: [], visitors: [] },
      { name: 'cs-media', kind: 'stack', stack: 'media', v4_subnet: '172.29.1.0/24', v6_subnet: '2001:db8:1::/64', home_apps: ['qbittorrent', 'sonarr'], visitors: [] },
      { name: 'cs-observe', kind: 'link', stack: null, v4_subnet: null, v6_subnet: null, home_apps: [], visitors: ['sonarr'] },
    ],
    apps: [
      mapApp({ memberships: [membership(), membership({ network: 'cs-observe', via: 'link_net' })] }),
      mapApp({ id: 'qbittorrent', ports: [], memberships: [membership()] }),
    ],
    grants: [],
    vpn: { deployed: false, members: [], deployed_members: [], networks: [], port_forwarding: false },
    segmentation: {
      phase: 'done', job_active: false,
      apps: [{ app_id: 'sonarr', status: 'segmented', attempts: 1 }, { app_id: 'qbittorrent', status: 'segmented', attempts: 1 }],
    },
    host: { publish_ip_v4: '192.0.2.10', publish_ip_v6: null },
    errors: [],
    ...over,
  }
}

/** The migration ended partial with one failed app. */
export function partialDoc(over: Partial<MapDoc> = {}): MapDoc {
  return mapDoc({
    phase: 'partial',
    segmentation: {
      phase: 'partial', job_active: false,
      apps: [
        { app_id: 'qbittorrent', status: 'segmented', attempts: 1 },
        { app_id: 'sonarr', status: 'failed', attempts: 2, last_error: 'example: network not found' },
      ],
    },
    ...over,
  })
}
