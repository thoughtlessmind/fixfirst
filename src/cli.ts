#!/usr/bin/env node
import { parseArgs, stripVTControlCharacters } from 'node:util'
import { collect } from './collect.ts'
import { rank, type Fix } from './rank.ts'

const HELP = `fixfirst: the Homebrew upgrades that fix real vulnerabilities, most urgent first

  --all    show every fix, not just the top 5
  --json   print everything as JSON
  --help   show this message

It never upgrades anything. The names and versions of your Homebrew packages'
source repositories go to OSV.dev. Run "brew update" first for the newest versions.`

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
// Advisory text comes from strangers: keep it from driving the terminal.
const clean = (s: string) => stripVTControlCharacters(s).replace(/[\x00-\x1f\x7f-\x9f]/g, ' ')

function whoRunsIt(f: Fix): string {
  const by = f.usedBy.length ? `used by ${f.usedBy.slice(0, 3).join(', ')}${f.usedBy.length > 3 ? ` and ${f.usedBy.length - 3} more` : ''}` : ''
  if (f.command === 'active') return ['your shell runs this copy', by].filter(Boolean).join('; ')
  if (f.command === 'shadowed') return `your shell runs a different copy${by ? `; this one is ${by}` : ''}`
  return by || (f.requested ? 'you installed it; not on your PATH' : 'nothing you installed uses it')
}

function show(f: Fix, i: number): string {
  const label = f.exploitedIn ? `${f.severity}, EXPLOITED` : f.severity
  const risks = [
    f.majorJump && `major version jump (${f.from} → ${f.to}), so check its release notes`,
    f.pinned && `you pinned it; run "brew unpin ${f.formula}" first`,
  ].filter(Boolean)
  return [
    `${i + 1}. ${f.formula} ${f.from} → ${f.to}  [${label}]`,
    `   Fixes ${plural(f.fixes.length, 'vulnerability', 'vulnerabilities')}${f.remaining.length ? `; ${f.remaining.length} would remain` : ''}` +
      (f.daysKnown === null ? '' : `. Oldest has been public for ${plural(f.daysKnown, 'day')}`),
    f.worst && `   Worst: ${clean(f.worst)}`,
    f.exploitedIn && `   Attackers have used this against: ${clean(f.exploitedIn)}`,
    `   Who runs it: ${whoRunsIt(f)}`,
    risks.length > 0 && `   Before upgrading: ${risks.join('; ')}`,
    `   $ brew upgrade ${f.formula}`,
  ]
    .filter(Boolean)
    .join('\n')
}

async function main() {
  const { values } = parseArgs({ options: { all: { type: 'boolean' }, json: { type: 'boolean' }, help: { type: 'boolean' } } })
  if (values.help) return console.log(HELP)

  if (process.stderr.isTTY) console.error('Scanning Homebrew, about 30 seconds...')
  const scan = await collect()
  const { fixes, unfixed, windowsOnly } = rank(scan)
  const { checked, notScanned, warnings } = scan
  if (values.json) return console.log(JSON.stringify({ fixes, unfixed, windowsOnly, checked, notScanned, warnings }, null, 2))

  const total = scan.findings.reduce((n, f) => n + f.vulnerabilities.length, 0)
  const shown = values.all ? fixes : fixes.slice(0, 5)
  console.log(`${plural(total, 'vulnerability', 'vulnerabilities')} in ${plural(scan.findings.length, 'package')}. ${plural(fixes.length, 'upgrade')} would help.\n`)
  for (const [i, f] of shown.entries()) console.log(`${show(f, i)}\n`)
  if (fixes.length > shown.length) console.log(`${fixes.length - shown.length} more: ${fixes.slice(shown.length).map((f) => f.formula).join(', ')} (--all shows them)`)

  const useless = unfixed.filter((u) => u.upgradeWontHelp)
  const waiting = unfixed.filter((u) => !u.upgradeWontHelp && !fixes.some((f) => f.formula === u.formula))
  const list = (us: typeof unfixed) => us.map((u) => `${u.formula} (${u.exploitedIn ? 'EXPLOITED, ' : ''}${u.severity.toLowerCase()})`).join(', ')
  if (useless.length) console.log(`Upgrade exists, but no confirmed security fix in it: ${list(useless)}`)
  if (waiting.length) console.log(`No upgrade yet: ${list(waiting)}`)
  if (windowsOnly.length) console.log(`Ignored: ${plural(windowsOnly.length, 'Windows-only vulnerability', 'Windows-only vulnerabilities')}`)
  if (notScanned.length) console.log(`Not checked: ${plural(notScanned.length, 'package')} Homebrew can't match to a source, and all apps (casks)`)
  for (const w of warnings) console.log(`Warning: ${w}`)
}

main().catch((error: Error) => {
  console.error(`fixfirst: ${error.message}`)
  process.exitCode = 1
})
