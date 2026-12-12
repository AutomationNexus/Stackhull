/* What a routed page shows while its chunk loads: the skeleton bars of a loading panel, with a
   visually hidden status for assistive tech. The status sits outside the busy region so it is announced. Used
   below the shell (the nav and topbar stay up) and for the setup wizard, which has no shell. */
import { Skeleton } from './ui/Skeleton'

export function PageFallback() {
  return (
    <>
      <p role="status" className="sr-only">Loading page</p>
      <div className="stack" aria-busy="true">
        <Skeleton width="30%" />
        <Skeleton lines={4} />
      </div>
    </>
  )
}
