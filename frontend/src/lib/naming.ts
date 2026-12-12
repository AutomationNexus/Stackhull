/* The panel's share of the names built from the command tag: the same values as `stackhull.core.naming`.
   `tests/contract/test_panel_naming_twin.py` reads this file and compares every constant with the Python
   module, so the two sides cannot drift apart. */

/** The short command tag; every derived name below is built from it. */
export const TAG = 'cs'

/** The Docker object prefix: project names, container names and edge routers. */
export const PREFIX = `${TAG}-`

/** The CSRF cookie the API sets and every mutating call reads. */
export const CSRF_COOKIE = `${TAG}_csrf`

/** The API value for "reachable behind this product's sign-in". */
export const SIGNIN_PRODUCT = TAG

/** The DNS record owner the plan writes for our records; display reads key off it. */
export const DNS_OWNER = TAG

/** The browser's remembered choices: one localStorage key each. */
export const STORAGE = {
  theme: `${TAG}.theme`,
  nav: `${TAG}.nav`,
  appsView: `${TAG}.dashboard.apps-view`,
} as const

/** The key the logs and exec routes take for container `name` of app `id`: `main` when the name is the
    project itself, the sidecar key when it is `<prefix><id>-<key>`, and the name itself for a foreign one. */
export function containerKey(name: string, id: number | string): string {
  const project = `${PREFIX}${id}`
  return name === project ? 'main' : name.startsWith(`${project}-`) ? name.slice(project.length + 1) : name
}
