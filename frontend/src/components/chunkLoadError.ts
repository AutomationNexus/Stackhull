/* A failed dynamic import of a page chunk. Kept out of ErrorBoundary.tsx so that file exports only
   components, which React Fast Refresh needs to hot-reload it. */

/** The three browsers' wording for a failed dynamic `import()` of a module, webpack's `ChunkLoadError`, and Vite's own
 *  `Unable to preload CSS for <url>`: its preload helper checks a lazy chunk's stylesheet before the `import()`, so a
 *  stale Shell tab (the one chunk with a CSS file) rejects with that message even when the JS file is gone too. */
const CHUNK_ERROR = /ChunkLoadError|failed to fetch dynamically imported module|error loading dynamically imported module|importing a module script failed|unable to preload css for/i

/** True when `e` is a failed dynamic import: the page's code is gone or unreachable, not broken. */
export function isChunkLoadError(e: unknown): boolean {
  if (typeof e === 'string') return CHUNK_ERROR.test(e)
  if (typeof e !== 'object' || e === null) return false
  const { name, message } = e as { name?: unknown; message?: unknown }
  return CHUNK_ERROR.test(`${typeof name === 'string' ? name : ''}: ${typeof message === 'string' ? message : ''}`)
}
