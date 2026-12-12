import type { ComponentType, ReactNode } from 'react'
import { post, type Schemas } from '../../api/client'
import { AdminStep } from './steps/AdminStep'
import { AppsStep } from './steps/AppsStep'
import { DomainCertsStep, DomainCertsSummary } from './steps/DomainCertsStep'
import { HardwareStep } from './steps/HardwareStep'
import { InstallStep } from './steps/InstallStep'
import { NetworkStep, NetworkSummary } from './steps/NetworkStep'
import { ReviewStep } from './steps/ReviewStep'
import { StorageStep, StorageSummary } from './steps/StorageStep'
import { TokenStep } from './steps/TokenStep'
import { UpdatesStep, UpdatesSummary } from './steps/UpdatesStep'

export type SetupStatus = Schemas['SetupStatus']
export type SetupValues = Schemas['SetupValues']

/** What the steps pass along. Held in the wizard only; the token goes at the admin POST. */
export interface Shared {
  token: string
  values: SetupValues
  fix: boolean
  apps: string[]
  /** The ticked apps whose warning the Apps step showed: the install sends them as `acknowledge`. */
  acknowledge: string[]
  /** The Apps step was continued once, so an empty choice is the operator's and the core apps are not ticked again. */
  appsChosen?: boolean
  order: string[]
  /** What the domain step saved, for its summary. */
  certs?: { domain: string; panelHost: string; challenge: string; staging: boolean; status: string }
  /** The default for new apps: `safe` turns auto-update on, the other two are notify-only on the server. */
  updates?: 'safe' | 'notify' | 'manual'
}

export interface StepProps {
  onDone: () => void
  onBack: () => void
  /** Jump to another step by id, e.g. the Apps step sends an app that needs a domain back to the domain step. */
  goToStep?: (id: string) => void
  shared: Shared
  /** Every registered step's `Summary`, for the review step. */
  summaries: ReactNode
}

export interface WizardStep {
  id: string
  title: string
  /** One line under the step's heading; the rail shows only the title. */
  description?: string
  Component: ComponentType<StepProps>
  isComplete: (s: SetupStatus) => boolean
  Summary?: ComponentType<{ shared: Shared }>
}

/** The wizard's one writer of `Shared`. */
export const put = (s: Shared, patch: Partial<Shared>) => void Object.assign(s, patch)

export const newShared = (): Shared => ({ token: '', values: {}, fix: false, apps: [], acknowledge: [], order: [] })

/** Preflight the candidate values; blank fields mean "keep the default". */
export function preflight(values: SetupValues) {
  const body = Object.fromEntries(Object.entries(values).filter(([, v]) => v))
  return post<Schemas['PreflightOut']>('/api/system/setup/preflight', body)
}

export const STEPS: WizardStep[] = [
  { id: 'token', title: 'Setup token', description: 'A one-time token from the host, so only its operator can finish the setup.', Component: TokenStep, isComplete: (s) => s.admin },
  { id: 'admin', title: 'Administrator', description: 'The account that signs in to this panel.', Component: AdminStep, isComplete: (s) => s.admin },
  // A read-only orientation step with no setup-status flag: it informs and never blocks a resume.
  { id: 'hardware', title: 'This machine', description: 'Cores, memory, free space and the GPU, against what runs comfortably.', Component: HardwareStep, isComplete: () => true },
  { id: 'storage', title: 'Storage', description: 'Where the apps keep their config and their data.', Component: StorageStep, isComplete: (s) => s.storage, Summary: StorageSummary },
  { id: 'network', title: 'Network', description: 'The IPv6 mode of the app network; Continue creates it.', Component: NetworkStep, isComplete: (s) => s.network, Summary: NetworkSummary },
  { id: 'domain-certs', title: 'Domain & certs', description: 'An optional domain, and how its certificates are issued.', Component: DomainCertsStep, isComplete: (s) => s.domain, Summary: DomainCertsSummary },
  // A preference, not a host fact: the setup status has no flag to read, so it never blocks a resume.
  { id: 'updates', title: 'Updates', description: 'How apps keep themselves current.', Component: UpdatesStep, isComplete: () => true, Summary: UpdatesSummary },
  { id: 'apps', title: 'Apps', description: 'What to install now; the store has the rest.', Component: AppsStep, isComplete: () => false },
  { id: 'review', title: 'Review', description: 'Check the choices before anything is installed.', Component: ReviewStep, isComplete: () => false },
  { id: 'install', title: 'Install', description: 'The selected apps are installed one at a time, in order.', Component: InstallStep, isComplete: () => false },
]
