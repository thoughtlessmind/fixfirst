import { createRequire } from 'node:module'

export const SEVERITIES = ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const
export type Severity = (typeof SEVERITIES)[number]

const score = createRequire(import.meta.url)('../vendor/cvss4.cjs') as (m: Record<string, string>) => number

/** `brew vulns` reports CVSS v4 ratings as UNKNOWN, so we score those vectors ourselves. */
export function scoreV4(vector: string): number {
  const metrics = Object.fromEntries(vector.split('/').slice(1).map((part) => part.split(':')))
  return score({ E: 'X', CR: 'X', IR: 'X', AR: 'X', ...metrics })
}

const BASE = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA']

export function severityV4(vector: string): Severity {
  if (!vector.startsWith('CVSS:4.0/') || !BASE.every((m) => vector.includes(`/${m}:`))) return 'UNKNOWN'
  const s = scoreV4(vector)
  if (s >= 9) return 'CRITICAL'
  if (s >= 7) return 'HIGH'
  if (s >= 4) return 'MEDIUM'
  return s >= 0 ? 'LOW' : 'UNKNOWN'
}
