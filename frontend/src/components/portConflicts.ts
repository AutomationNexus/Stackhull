/* The install previews' host-port clashes: the server checks the ports an install would publish and
   says what holds each one. A clash on the lan web port a first install would move reads `moved` with
   the port it picks; anything else reads `blocked` and fails the allocation step with the same words. The
   dialog only shows the lines — the install itself decides, and nothing here is a gate. */

export interface PortConflict {
  container: string
  container_port: number
  proto: string
  host_port: number
  family: string
  host_ip: string
  kind: 'bind' | 'app' | 'container' | 'process'
  holder: string
  /** `8080/tcp on 0.0.0.0 is published by qbittorrent (main)`, in the server's words. */
  message: string
  resolution: 'moved' | 'blocked'
  /** Where the install moves the port; set only when `resolution` is `moved`. */
  move_to: number | null
  /** The allocation error's suggestion; set only when `resolution` is `blocked`. */
  next_free: number | null
}

const isConflict = (v: unknown): v is PortConflict => {
  const c = v as Partial<PortConflict> | null
  return !!c && typeof c.message === 'string' && typeof c.host_port === 'number' &&
    (c.resolution === 'moved' || c.resolution === 'blocked')
}

/** The conflicts of a preview's `port_conflicts`, discarding anything the server's shape did not promise. */
export const readConflicts = (raw: unknown): PortConflict[] => (Array.isArray(raw) ? raw.filter(isConflict) : [])

/** One line of the dialog: the clash, and what the install does about it. */
export function conflictLine(c: PortConflict): { text: string; tone: 'note' | 'warn' } {
  if (c.resolution === 'moved') {
    return { text: `${c.message}; the install will move it to ${c.move_to}.`, tone: 'note' }
  }
  const hint = c.next_free === null ? '' : `; the next free port is ${c.next_free}`
  return { text: `${c.message}${hint}. The install stops there until it is free.`, tone: 'warn' }
}
