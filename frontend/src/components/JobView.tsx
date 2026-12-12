import { useEffect, useRef } from 'react'
import { useJobEvents } from '../api/jobs'
import { JOB_TONES } from '../lib/jobStatus'
import { utcStamp } from '../lib/download'
import { gateText, healthGate, jobSteps } from './jobSteps'
import { Badge } from './ui/Badge'
import { LogView } from './ui/LogView'
import { Meter } from './ui/Meter'

/** Live state, follow-mode log and final result of one job. `head={false}` leaves out the "Job N" line and its
    status badge, for a page that shows them itself (the Jobs detail page). */
export function JobView({ jobId, onEnd, head = true }: { jobId: number; onEnd?: (status: string) => void; head?: boolean }) {
  const ev = useJobEvents(jobId)
  const endRef = useRef(onEnd)
  const endedFor = useRef<number | null>(null)
  useEffect(() => {
    endRef.current = onEnd
  })

  // `onEnd` fires once per job, whichever path ended it: the stream, the poll, or neither. When neither can say
  // how the job ended, the callers get its last known status (running/queued), which none of them reads as
  // success, so a page that clears its busy state in `onEnd` is usable again.
  const ended = ev.done ? ev.status : ev.failed ? (ev.status ?? 'running') : null
  useEffect(() => {
    if (ended === null || endedFor.current === jobId) return
    endedFor.current = jobId
    endRef.current?.(ended)
  }, [ended, jobId])

  // the named steps and the health gate's live result, read off the same log the view shows.
  const steps = jobSteps(ev.lines)
  const gate = healthGate(ev.lines)

  return (
    <section aria-label={`Job ${jobId}`} className="job">
      {head && (
        <p className="job-head">
          <span>{`Job ${jobId}`}</span>
          <Badge tone={JOB_TONES[ev.status ?? ''] ?? 'info'} dot>{ev.status ?? 'waiting'}</Badge>
          {ev.progress !== null && !ev.done && <span className="muted">{`${ev.progress}%`}</span>}
        </p>
      )}
      {steps.names.length > 0 && (
        <div className="job-steps">
          <ol aria-label="Job steps">
            {steps.names.map((name, i) => (
              <li key={`${i}-${name}`}
                aria-current={!ev.done && i === steps.names.length - 1 ? 'step' : undefined}>{name}</li>
            ))}
          </ol>
          {gate && <p role="status" aria-label="Health gate" data-gate={gate.status}>{gateText(gate)}</p>}
        </div>
      )}
      {ev.progress !== null && !ev.done && (
        <Meter value={ev.progress} label={`Job ${jobId} progress`} text={`${ev.progress}%`} tone="info" />
      )}
      <LogView
        lines={ev.lines}
        dropped={ev.dropped}
        label={`Log of job ${jobId}`}
        empty=""
        downloadName={`job-${jobId}-${utcStamp()}.log`}
      />
      {ev.polling && <p role="status">Live log lost - checking the job status...</p>}
      {(ev.failed || ev.problem) && <p role="alert">{ev.problem ?? 'The live log connection was lost.'}</p>}
      {ev.done && (
        <p role="status" data-status={ev.status}>
          {ev.status === 'succeeded' ? 'Finished successfully.' : `Job ${ev.status}.`}
          {ev.error ? ` ${ev.error}` : ''}
        </p>
      )}
    </section>
  )
}
