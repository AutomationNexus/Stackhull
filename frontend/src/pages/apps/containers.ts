import type { Schemas } from '../../api/client'
import { containerKey } from '../../lib/naming'

/** The key the logs and exec routes take: `main`, or the sidecar key of `<prefix><id>-<key>`. */
export const keyOf = (id: string, name: string) => containerKey(name, id)

/** The container keys of an app, `main` first when the app lists none. */
export const containerKeys = (app: Schemas['AppDetail']) =>
  app.containers.length ? app.containers.map((c) => keyOf(app.id, c.name)) : ['main']
