/* The stack install plan on a page: shown while `/api/stacks/plan` is live and, once this page has
   seen it, until the operator dismisses the result. The Store and the Installed page both mount it above their
   content, so a plan started from either dialog, another tab or a reload is followed in the same way. */
import type { Schemas } from '../api/client'
import { stackTitle } from '../pages/store/groups'
import { PlanProgress } from './PlanProgress'
import { Panel } from './ui/Panel'
import type { useStackPlan } from './useStackPlan'

type Stack = Schemas['StackOut']

export function StackPlanBanner({ state, stacks, onJobEnd }: {
  state: ReturnType<typeof useStackPlan>
  stacks?: Stack[]
  /** One app's job ended: reload what the install changed. */
  onJobEnd: () => void
}) {
  if (!state.show) return null
  const names = Object.fromEntries((stacks ?? []).flatMap((s) => s.members.map((m) => [m.id, m.name] as const)))
  const title = state.plan?.stack ? stackTitle(state.plan.stack, stacks) : 'Stack'
  return (
    <Panel title={`${title} install`}>
      <PlanProgress planUrl="/api/stacks/plan" actionUrl="/api/stacks/plan" names={names}
        onJobEnd={() => { onJobEnd(); state.reload() }} onDone={state.dismiss} doneLabel="Dismiss" />
    </Panel>
  )
}
