/* What a job's log says it is doing: `JobContext.step` logs one `-- <name>` line per named step, and the
   health gate logs its own waiting/probe/pass/fail lines. Pure over the line list, so the job view never parses
   anything itself and a test pins the shapes (`src/stackhull/core/jobs.py`, `lifecycle/health.py`). */

export interface StepList {
  /** Every named step the log carries, in order. */
  names: string[]
  /** The step that started last, or `null` before the first one. */
  current: string | null
}

export type GateState =
  | { status: 'waiting'; detail: string }
  | { status: 'passed'; seconds: number | null }
  | { status: 'failed'; detail: string }

/* The job log writer stamps every stored line `<ISO-8601 UTC> <text>` (`JobContext.log`); the live stream sends the
   bare text, so both shapes reach the panel. */
const STAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z /
const bare = (text: string): string => text.replace(STAMP, '')

const STEP = /^-- (.+)$/
const WAIT = /^waiting for [^:]+: (.*)$/
const PROBE = /^health probe .* after (\d+)s$/
const FAILED = /^health gate failed: (.*)$/
const PASSED = 'health gate passed'

/** The steps a job logged; the last `-- <name>` line is the one running (or the one it died on). */
export function jobSteps(lines: { text: string }[]): StepList {
  const names = lines.flatMap((l) => {
    const m = STEP.exec(bare(l.text))
    return m ? [m[1]] : []
  })
  return { names, current: names.length ? names[names.length - 1] : null }
}

/** The health gate's state from the lines after its last step started: waiting, passed (`after Ns`) or failed. */
export function healthGate(lines: { text: string }[]): GateState | null {
  const start = lines.map((l) => bare(l.text)).lastIndexOf('-- health gate')
  if (start < 0) return null
  let state: GateState | null = null
  let probeSeconds: number | null = null
  for (const raw of lines.slice(start + 1)) {
    const text = bare(raw.text)
    if (text === PASSED) {
      state = { status: 'passed', seconds: probeSeconds }
    } else if (FAILED.test(text)) {
      state = { status: 'failed', detail: FAILED.exec(text)![1] }
    } else {
      const probe = PROBE.exec(text)
      if (probe) {
        probeSeconds = Number(probe[1])
        state = { status: 'passed', seconds: probeSeconds }
      }
      const wait = WAIT.exec(text)
      if (wait) state = { status: 'waiting', detail: wait[1] }
    }
  }
  return state
}

/** The gate's one line for the job view. */
export function gateText(gate: GateState): string {
  if (gate.status === 'waiting') return `Health gate: ${gate.detail}`
  if (gate.status === 'failed') return `Health gate failed: ${gate.detail}`
  return gate.seconds === null ? 'Health gate passed.' : `Health gate passed after ${gate.seconds}s.`
}
