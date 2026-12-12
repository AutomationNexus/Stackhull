import { useEffect, useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router'
import { api, type Schemas } from '../../api/client'
import { useAuth } from '../../auth/context'
import { Brand } from '../../components/Brand'
import { ServerUnreachable } from '../../components/ServerUnreachable'
import { CircleCheck } from '../../components/ui/icons'
import { PRODUCT_NAME } from '../../lib/brand'
import { newShared, STEPS, type SetupStatus, type WizardStep } from './steps'

/**
 * The setup frame: Brand and title, the progress rail, then the current step in one panel whose
 * Back / Continue row is the panel's footer. Renders whatever the registry holds, in order, and resumes
 * after a reload. The rail's items are exactly the step titles; the done state is an icon with a label.
 */
export function Wizard({ steps = STEPS }: { steps?: WizardStep[] }) {
  const { status, error } = useAuth()
  const navigate = useNavigate()
  const [shared] = useState(newShared)
  const [at, setAt] = useState<number | null>(null)
  const [done, setDone] = useState(false)
  const [v1, setV1] = useState<string | null | false>(false) // false: none found; else the v1 version

  useEffect(() => {
    if (at !== null || status === 'loading' || status === 'anon' || status === 'unreachable' || status === 'error') return
    if (status === 'setup') {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- start at the first step
      setAt(0)
      return
    }
    api<SetupStatus>('/api/system/setup')
      .then((s) => {
        // done once every step before apps is complete, so an inserted step still resumes
        const first = steps.findIndex((x) => !x.isComplete(s))
        const apps = steps.findIndex((x) => x.id === 'apps')
        const install = steps.findIndex((x) => x.id === 'install')
        if (first === -1 || (apps !== -1 && first >= apps)) {
          // a live install plan resumes at its step instead of the dashboard
          if (s.install_live && install !== -1) setAt(install)
          else setDone(true)
        } else setAt(first)
      })
      .catch(() => setAt(0))
  }, [at, status, steps])

  if (status === 'anon' || done) return <Navigate to="/" replace />
  if (status === 'unreachable') return <ServerUnreachable />
  if (status === 'error') return <ServerUnreachable problem={error} />
  if (at === null) return <p className="loading">Loading...</p>
  const step = steps[at]
  // After the admin account a v1 install is migrated in place: skip storage, network, domain and apps.
  const next = () => {
    if (step.id !== 'admin') return at + 1 < steps.length ? setAt(at + 1) : navigate('/')
    api<Schemas['V1Detected']>('/api/migrate/v1')
      .then((d) => (d.detected ? setV1(d.version ?? null) : setAt(at + 1)), () => setAt(at + 1))
  }
  const summaries = steps.map(({ id, Summary }) => Summary && <Summary key={id} shared={shared} />)
  return (
    <main className="setup">
      <header className="setup-head">
        <Brand />
        <h1>Set up {PRODUCT_NAME}</h1>
      </header>
      <div className="setup-grid">
        <div className="setup-rail glass">
          {/* below 640 px the list is visually collapsed to this line; it stays in the DOM for assistive tech */}
          <p className="setup-now" aria-hidden="true">
            <span className="muted">{`Step ${at + 1} of ${steps.length}`}</span>
            <strong>{step.title}</strong>
          </p>
          <ol className="setup-steps" aria-label="Setup steps">
            {steps.map((s, i) => (
              <li key={s.id} data-state={i < at ? 'done' : i === at ? 'current' : 'todo'} aria-current={i === at ? 'step' : undefined}>
                {i < at && <CircleCheck role="img" aria-label="Completed" />}
                {s.title}
              </li>
            ))}
          </ol>
        </div>
        {v1 !== false ? (
          <section className="panel setup-step" aria-label="v1 install found">
            <div className="panel-head"><h2>A v1 install was found</h2></div>
            <div className="panel-body">
              <p>{`The predecessor (cognitivesystems${v1 ? ` ${v1}` : ' 0.1.x'}) is installed on this host. The migration imports its storage, network, domain and apps, so those setup steps are skipped.`}</p>
              <Link to="/system/v1-import">Continue to System, v1 import</Link>
            </div>
          </section>
        ) : (
          <div className="panel setup-step">
            <div className="panel-head"><h2>{step.title}</h2></div>
            <div className="panel-body">
              {step.description && <p className="setup-lead">{step.description}</p>}
              <step.Component
                key={step.id}
                shared={shared}
                summaries={summaries}
                onDone={next}
                onBack={() => setAt(Math.max(0, at - 1))}
                goToStep={(id) => { const i = steps.findIndex((x) => x.id === id); if (i !== -1) setAt(i) }}
              />
            </div>
          </div>
        )}
      </div>
    </main>
  )
}
