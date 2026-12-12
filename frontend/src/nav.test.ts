import { expect, test } from 'vitest'
import { NAV, NAV_ICONS } from './nav'

// The table is grouped into six sections; the exact sequence is the sidebar's reading order. It has the
// Needs attention entry straight after Dashboard; Network map right after Networks & ports; and
// Logs right after Jobs.
test('the nav is 26 entries in six sections, in table order', () => {
  expect(NAV).toEqual([
    { path: '/', label: 'Dashboard', section: 'Overview' },
    { path: '/attention', label: 'Needs attention', section: 'Overview' },
    { path: '/apps', label: 'Installed', section: 'Apps' },
    { path: '/store', label: 'Store', section: 'Apps' },
    { path: '/links', label: 'App links', section: 'Apps' },
    { path: '/jobs', label: 'Jobs', section: 'Operations' },
    { path: '/logs', label: 'Logs', section: 'Operations' },
    { path: '/audit', label: 'Audit log', section: 'Operations' },
    { path: '/system/doctor', label: 'Doctor', section: 'Operations' },
    { path: '/system/stats', label: 'Stats', section: 'Operations' },
    { path: '/system/cleanup', label: 'Cleanup', section: 'Operations' },
    { path: '/settings/network', label: 'Networks & ports', section: 'Networking' },
    { path: '/network/map', label: 'Network map', section: 'Networking' },
    { path: '/settings/vpn', label: 'Shared VPN', section: 'Networking' },
    { path: '/settings/domain', label: 'Domain & certs', section: 'Networking' },
    { path: '/settings/dns', label: 'DNS', section: 'Networking' },
    { path: '/settings/external-routes', label: 'External routes', section: 'Networking' },
    { path: '/settings/storage', label: 'Storage', section: 'Settings' },
    { path: '/settings/backups', label: 'Backups', section: 'Settings' },
    { path: '/settings/updates', label: 'Updates', section: 'Settings' },
    { path: '/settings/registries', label: 'Registries', section: 'Settings' },
    { path: '/settings/app-packs', label: 'App packs', section: 'Settings' },
    { path: '/settings/notifications', label: 'Notifications', section: 'Settings' },
    { path: '/settings/auth', label: 'Auth', section: 'Settings' },
    { path: '/system/self-update', label: 'Self-update', section: 'System' },
    { path: '/system/v1-import', label: 'v1 import', section: 'System' },
  ])
  expect([...new Set(NAV.map((n) => n.section))]).toEqual([
    'Overview', 'Apps', 'Operations', 'Networking', 'Settings', 'System',
  ])
})

test('every nav entry has its own distinct icon', () => {
  expect(new Set(Object.values(NAV_ICONS)).size).toBe(NAV.length)
  expect(Object.keys(NAV_ICONS)).toHaveLength(NAV.length)
})
