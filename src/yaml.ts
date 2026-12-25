export type Yaml = string | number | boolean | null | Yaml[] | { [key: string]: Yaml }

/**
 * Reads the plain YAML people write in pnpm-workspace.yaml and .yarnrc.yml, and throws on the rest: escapes, anchors, tags, block text.
 * Being strict is the point. A stranger's file must never mean one thing to our checks and another to pnpm or Yarn.
 */
export function parseYaml(text: string, file = 'pnpm-workspace.yaml'): Yaml {
  const unsupported = (what: string) => new Error(`its ${file} has something fixfirst can't read: ${what.trim().slice(0, 60)}`)
  const lines = text.replace(/^\ufeff/, '').split(/\r?\n/).map(withoutComment).filter((line) => line.trim())
  if (lines.length > 5000) throw unsupported('more than 5,000 lines')
  if (/^--- *$/.test(lines[0] ?? '')) lines.shift()
  for (const line of lines) if (line.length > 2000 || /[^\x20-\x7e\xa0-\u2027\u202a-\uffff]|\u0085|\\|^(---|\.\.\.|%)/.test(line)) throw unsupported(line)

  const indentOf = (line: string) => line.length - line.trimStart().length
  const isItem = (line: string) => /^ *-( |$)/.test(line)

  function plain(s: string): Yaml {
    const quoted = /^"([^"]*)"$/.exec(s)?.[1] ?? /^'((?:[^']|'')*)'$/.exec(s)?.[1].replaceAll("''", "'")
    if (quoted !== undefined) return quoted
    if (/^["'&*!|>%@`?{}[\],]|: |:$|^- |^<<$/.test(s)) throw unsupported(s)
    if (/^(true|false)$/.test(s)) return s === 'true'
    if (/^(0|[1-9]\d{0,14})$/.test(s)) return Number(s)
    return s === '' || s === 'null' || s === '~' ? null : s
  }

  /** Splits "key: value" at the first colon that ends a key. */
  function entry(s: string): [string, string] {
    const [, key, value = ''] = /^("[^"]*"|'(?:[^']|'')*'|[^"'\s].*?)\s*:(?:\s+(.*))?$/.exec(s) ?? []
    if (key === undefined) throw unsupported(s)
    return [String(plain(key)), value]
  }

  function object(entries: [string, Yaml][]): Yaml {
    if (new Set(entries.map(([key]) => key)).size < entries.length) throw unsupported('the same setting twice')
    return Object.fromEntries(entries)
  }

  /** `[a, b]` or `{a: b}`. */
  function flow(s: string): Yaml {
    const parts: string[] = []
    let depth = 0
    let quote = ''
    let part = ''
    for (const c of s.slice(1, -1)) {
      if (quote) quote = c === quote ? '' : quote
      else if (c === '"' || c === "'") quote = c
      else if (c === '[' || c === '{') depth++
      else if (c === ']' || c === '}') depth--
      if (c === ',' && depth === 0 && !quote) [part] = ['', parts.push(part)]
      else part += c
    }
    if (depth !== 0 || quote || s.at(-1) !== (s[0] === '[' ? ']' : '}')) throw unsupported(s)
    if (part.trim()) parts.push(part)
    const items = parts.map((p) => p.trim())
    return s[0] === '[' ? items.map(value) : object(items.map(entry).map(([k, v]) => [k, value(v)]))
  }

  const value = (s: string): Yaml => (/^[[{]/.test(s) ? flow(s) : plain(s))

  /** A value after its key or dash, which may continue on the lines below. */
  function after(rest: string, indent: number, isKey: boolean): Yaml {
    if (/^[[{]/.test(rest)) {
      const count = (s: string, chars: RegExp) => s.match(chars)?.length ?? 0
      while (count(rest, /[[{]/g) > count(rest, /[\]}]/g) && lines.length) rest += ` ${lines.shift()!.trim()}`
      if (rest.length > 10_000) throw unsupported(rest)
      return value(rest)
    }
    if (rest) return value(rest)
    const next = lines[0]
    if (next && (indentOf(next) > indent || (isKey && indentOf(next) === indent && isItem(next)))) return block(indentOf(next))
    return null
  }

  function block(indent: number): Yaml {
    const isList = isItem(lines[0])
    const items: Yaml[] = []
    const entries: [string, Yaml][] = []
    while (lines.length && indentOf(lines[0]) === indent && isItem(lines[0]) === isList) {
      const line = lines.shift()!.trim()
      if (isList) items.push(after(line.slice(1).trim(), indent, false))
      else {
        const [key, rest] = entry(line)
        entries.push([key, after(rest, indent, true)])
      }
    }
    if (lines.length && indentOf(lines[0]) > indent) throw unsupported(lines[0])
    return isList ? items : object(entries)
  }

  if (lines.length === 0) return {}
  const result = block(indentOf(lines[0]))
  if (lines.length) throw unsupported(lines[0])
  return result
}

/** Writes one setting per line, because pnpm can't edit a file written any other way. */
export function toYaml(value: Yaml, indent = ''): string {
  const quote = (s: string) => `'${s.replaceAll("'", "''")}'`
  if (typeof value === 'string') return ` ${quote(value)}\n`
  if (value === null || typeof value !== 'object') return ` ${value}\n`
  const isList = Array.isArray(value)
  const entries = Object.entries(value)
  if (entries.length === 0) return isList ? ' []\n' : ' {}\n'
  return `\n${entries.map(([key, v]) => `${indent}${isList ? '-' : `${quote(key)}:`}${toYaml(v, `${indent}  `)}`).join('')}`
}

function withoutComment(line: string): string {
  let quote = ''
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    const before = line[i - 1] ?? ' '
    if (quote) quote = c === quote ? '' : quote
    // A quote only opens a string at the start of a value.
    else if ((c === '"' || c === "'") && /[\s[{,]/.test(before)) quote = c
    else if (c === '#' && /\s/.test(before)) return line.slice(0, i).trimEnd()
  }
  return line.trimEnd()
}
