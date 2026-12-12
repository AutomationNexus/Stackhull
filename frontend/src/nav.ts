/* The one navigation table: path, label and section are the single source for the sidebar, the
   breadcrumb and the command palette. Sections read in the dashboard's order (Overview, Apps, Operations,
   Networking, Settings, System); later work packages append entries into these six sections and never reorder
   them. The sidebar glyph is looked up by path from the same table, so a route can never enter the nav without
   its icon. */
import type { ComponentType, SVGProps } from 'react'
import {
  Activity, Bell, BellRing, Blocks, Box, CircleCheck, ClipboardList, Database, Download, FileText, Globe, HardDrive, Import, Key,
  LayoutDashboard, LayoutGrid, Link, Network, Package, RefreshCw, Route, ScrollText, ShieldCheck, Signpost,
  Trash2, Waypoints,
} from './components/ui/icons'

/** A vendored Lucide icon: 16 px by default, decorative unless the caller labels it. */
export type NavIcon = ComponentType<SVGProps<SVGSVGElement> & { size?: number }>

export interface NavItem {
  path: string
  label: string
  section: string
}

/** path, label, section, icon — the order here is the sidebar order (one distinct glyph per entry). */
const ENTRIES: readonly (readonly [string, string, string, NavIcon])[] = [
  ['/', 'Dashboard', 'Overview', LayoutDashboard],
  ['/attention', 'Needs attention', 'Overview', BellRing],
  ['/apps', 'Installed', 'Apps', LayoutGrid],
  ['/store', 'Store', 'Apps', Box],
  ['/links', 'App links', 'Apps', Link],
  ['/jobs', 'Jobs', 'Operations', ClipboardList],
  ['/logs', 'Logs', 'Operations', FileText],
  ['/audit', 'Audit log', 'Operations', ScrollText],
  ['/system/doctor', 'Doctor', 'Operations', CircleCheck],
  ['/system/stats', 'Stats', 'Operations', Activity],
  ['/system/cleanup', 'Cleanup', 'Operations', Trash2],
  ['/settings/network', 'Networks & ports', 'Networking', Network],
  ['/network/map', 'Network map', 'Networking', Waypoints],
  ['/settings/vpn', 'Shared VPN', 'Networking', ShieldCheck],
  ['/settings/domain', 'Domain & certs', 'Networking', Globe],
  ['/settings/dns', 'DNS', 'Networking', Signpost],
  ['/settings/external-routes', 'External routes', 'Networking', Route],
  ['/settings/storage', 'Storage', 'Settings', HardDrive],
  ['/settings/backups', 'Backups', 'Settings', Database],
  ['/settings/updates', 'Updates', 'Settings', Download],
  ['/settings/registries', 'Registries', 'Settings', Package],
  ['/settings/app-packs', 'App packs', 'Settings', Blocks],
  ['/settings/notifications', 'Notifications', 'Settings', Bell],
  ['/settings/auth', 'Auth', 'Settings', Key],
  ['/system/self-update', 'Self-update', 'System', RefreshCw],
  ['/system/v1-import', 'v1 import', 'System', Import],
]

export const NAV: NavItem[] = ENTRIES.map(([path, label, section]) => ({ path, label, section }))

/** The sidebar glyph per nav path; complete by construction (one table above). */
export const NAV_ICONS: Record<string, NavIcon> = Object.fromEntries(
  ENTRIES.map(([path, , , icon]) => [path, icon]),
)
