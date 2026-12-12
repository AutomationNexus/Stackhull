import { PlanProgress } from '../../../components/PlanProgress'
import type { StepProps } from '../steps'

/**
 * One install job per app, in order, run by the manager: the page starts the plan,
 * watches the current job and only retries or skips a failure. A reload or a second browser
 * re-attaches to the same server-side plan, so a closed tab no longer stops the sequence.
 * The progress view is shared with the stack install; this step only names the wizard's routes.
 */
export function InstallStep({ shared, onDone }: StepProps) {
  return (
    <PlanProgress
      planUrl="/api/system/setup/install"
      actionUrl="/api/system/setup/install"
      start={{ url: '/api/system/setup/install/start', apps: shared.order, acknowledge: shared.acknowledge }}
      onDone={onDone}
      doneLabel="Go to dashboard"
    />
  )
}
