// Loaded into the CLI by cli.test.ts, so those tests need no network.
import { appendFileSync } from 'node:fs'

const { osv = {}, offline, log } = JSON.parse(process.env.FAKE)
globalThis.fetch = async (url, init) => {
  if (offline) throw new TypeError('fetch failed')
  appendFileSync(log, `${url} ${init?.body ?? ''}\n`)
  const reply = (body) => new Response(JSON.stringify(body))
  if (url.endsWith('/querybatch')) {
    return reply({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (osv[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })) })) })
  }
  if (url.includes('/v1/vulns/GONE')) return new Response('', { status: 404 })
  if (url.includes('/v1/vulns/')) return reply({ id: url.split('/').at(-1), summary: 'Bad\x1b[2K\nthing', database_specific: { severity: 'HIGH' } })
  if (url.includes('cisa.gov')) return reply({ vulnerabilities: [{ cveID: 'CVE-KEV', vendorProject: 'Acme', product: 'Server' }] })
  if (url.endsWith('/dist/index.json')) return reply([])
  return reply({})
}
