/* Route-level code splitting: every page module exports its page by name, while React's `lazy` wants a
   default export. `lazyPage(() => import('./pages/X'), 'X')` adapts one to the other, so no page file changes.
   A name the loaded module lacks fails with a message that says which one, not with React's "Element type is
   invalid" for `undefined`. */
import { lazy, type ComponentType, type LazyExoticComponent } from 'react'

export function lazyPage<K extends string, M extends Record<K, ComponentType>>(
  load: () => Promise<M>,
  name: K,
): LazyExoticComponent<ComponentType> {
  return lazy(() =>
    load().then((m) => {
      const page = m[name]
      if (page == null) throw new Error(`lazyPage: "${name}" is not exported by the loaded module`)
      return { default: page }
    }),
  )
}
