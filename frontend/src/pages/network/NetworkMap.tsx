import { useApi } from '../../api/useApi'
import { Alert } from '../../components/ui/Alert'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { when } from '../dashboard/format'
import { AppsByNetwork } from './AppsByNetwork'
import { GrantsPanel } from './GrantsPanel'
import type { NetworkMapDoc } from './model'
import { NetworksTable } from './NetworksTable'
import { SegmentationCard } from './SegmentationCard'
import { VpnPanel } from './VpnPanel'

/** Networking -> Network map: the networks, who is at home on each, what else is joined to what, what is
    published and the migration's state, all as configured (the server reads stored settings, not Docker). One read
    per visit and per window focus; the only write is the confirmed retry inside the segmentation card. */
export function NetworkMap() {
  const map = useApi<NetworkMapDoc>('/api/network/map', { focusRefresh: true })
  const doc = map.data
  const refresh = (
    <Button onClick={map.reload} busy={map.fetching}>Refresh</Button>
  )
  const header = (
    <PageHeader
      title="Network map"
      summary={
        <>
          Networks and joins as configured. This page reads stored settings and does not inspect Docker; live joins come from grants and links.
          {doc && <> <span className="netmap-asof">{`As of ${when(doc.generated_at)}`}</span></>}
        </>
      }
      actions={refresh}
    />
  )

  if (!doc) {
    return (
      <div className="stack netmap">
        {header}
        {map.error
          ? <Panel title="Network map"><Alert tone="fail">{map.error}</Alert></Panel>
          : <Panel title="Network map" loading>{null}</Panel>}
      </div>
    )
  }

  return (
    <div className="stack netmap">
      {header}
      {map.error && <Alert tone="warn">{`Could not refresh this page, so it shows the last answer. ${map.error}`}</Alert>}
      {doc.errors.map((e, i) => (
        <Alert key={`${e.source}-${i}`} tone="warn">{`Some of this page could not be built: ${e.source}: ${e.message}`}</Alert>
      ))}
      <SegmentationCard seg={doc.segmentation} onReload={map.reload} />
      <NetworksTable networks={doc.networks} host={doc.host} />
      <AppsByNetwork networks={doc.networks} apps={doc.apps} />
      <GrantsPanel grants={doc.grants} />
      <VpnPanel vpn={doc.vpn} />
    </div>
  )
}
