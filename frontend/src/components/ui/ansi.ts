/* ANSI SGR colour for the log pane. Pure text in, spans out: the renderer never sees markup,
   only strings and a fixed set of class names. Only SGR (`ESC[...m`) is mapped: the 8 normal and 8 bright
   foreground colours, bold, and the resets. 256-colour, truecolour and backgrounds are dropped (the text
   stays), every other escape sequence and C0 control (except TAB) is stripped. State is per line: a colour
   left open ends at the line end. */

export interface AnsiSpan {
  text: string
  /** Fixed class names: `ansi-fg-0` .. `ansi-fg-15`, plus `ansi-bold`. */
  classes: string[]
}

const ESC = '\u001b'
const BEL = '\u0007'

/** Class for SGR foreground 30-37 (normal) / 90-97 (bright). */
function foreground(code: number): string | null {
  if (code >= 30 && code <= 37) return `ansi-fg-${String(code - 30)}`
  if (code >= 90 && code <= 97) return `ansi-fg-${String(code - 90 + 8)}`
  return null
}

/** One SGR parameter list (`31`, `1;32`, `0`, `38;5;200`). Returns the state after it. */
function applySgr(params: string, fg: string | null, bold: boolean): { fg: string | null; bold: boolean } {
  const codes = params === '' ? [0] : params.split(';').map((p) => Number(p || '0'))
  for (let i = 0; i < codes.length; i += 1) {
    const code = codes[i]
    if (code === 0) { fg = null; bold = false }
    else if (code === 1) bold = true
    else if (code === 22) bold = false
    else if (code === 39) fg = null
    else if (code === 38) {
      // Extended foreground: skip its arguments so they are not read as colours. Dropped, text stays.
      if (codes[i + 1] === 5) i += 2
      else if (codes[i + 1] === 2) i += 4
    } // 40-49 backgrounds and every other SGR are dropped.
    else {
      const f = foreground(code)
      if (f) fg = f
    }
  }
  return { fg, bold }
}

/** Parse one log line into spans of plain text plus fixed ANSI classes. */
export function parseAnsi(text: string): AnsiSpan[] {
  const spans: AnsiSpan[] = []
  let fg: string | null = null
  let bold = false
  let current = ''

  const push = () => {
    if (!current) return
    const classes = [...(fg ? [fg] : []), ...(bold ? ['ansi-bold'] : [])]
    spans.push({ text: current, classes })
    current = ''
  }

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (ch !== ESC) {
      // Keep TAB; drop every other C0 control and DEL.
      const code = text.charCodeAt(i)
      if (code < 0x20 && ch !== '\t') continue
      if (code === 0x7f) continue
      current += ch
      continue
    }
    push()
    const next = text[i + 1]
    if (next === '[') {
      // CSI: parameter/intermediate bytes then one final byte in 0x40-0x7e.
      let j = i + 2
      while (j < text.length && text.charCodeAt(j) >= 0x20 && text.charCodeAt(j) <= 0x3f) j += 1
      while (j < text.length && text.charCodeAt(j) >= 0x20 && text.charCodeAt(j) <= 0x2f) j += 1
      const final = text[j]
      if (final === 'm') {
        const state = applySgr(text.slice(i + 2, j), fg, bold)
        fg = state.fg
        bold = state.bold
      }
      i = j < text.length ? j : text.length - 1
    } else if (next === ']') {
      // OSC: ends at BEL or ESC \ (ST).
      let j = i + 2
      while (j < text.length && text[j] !== BEL && !(text[j] === ESC && text[j + 1] === '\\')) j += 1
      i = text[j] === BEL ? j : Math.min(j + 1, text.length - 1)
    } else {
      // A lone ESC (or any other escape) is dropped; the next character is read normally.
      i += 0
    }
  }
  push()
  return spans
}

/** The line's searchable and downloadable text: every escape removed, colours ignored. */
export function ansiToText(text: string): string {
  return parseAnsi(text).map((s) => s.text).join('')
}
