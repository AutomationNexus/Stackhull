/* The one gate every link taken from the API passes. An app url, a release-notes url or a
   note's own link may come from a manifest, a custom app or a GitHub release, so it is never put into an
   `href` as given: `javascript:`, `data:`, `vbscript:` and `file:` would run or read something on click. */

/**
 * The normalised `href` of an absolute `http:` or `https:` URL, or `null` for anything else (another scheme,
 * empty, unparsable, or a relative path).
 *
 * Relative input is refused on purpose: no API link is a path on this origin (app links are full URLs, or are
 * built here from `lan_port`), so a bare `/x` or `//host/x` is more likely a malformed value than a real link.
 * That is also why `new URL` gets no base: a base would resolve every relative string onto this origin and
 * let it through. The scheme check runs on the parsed protocol, which the URL parser lower-cases and from
 * which it strips tabs, newlines and leading blanks, so `JaVaScRiPt:` and `java\tscript:` do not slip past.
 */
export function safeHref(u: string | null | undefined): string | null {
  if (!u) return null
  let url: URL
  try {
    url = new URL(u)
  } catch {
    return null
  }
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null
}
