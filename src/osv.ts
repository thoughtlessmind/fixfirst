import type { OsvRecord } from './rank.ts'

export type Query = { ecosystem: string; name: string; version: string }

export async function getJson<T>(url: string, body?: unknown): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      const init = body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(20_000) })
      if (!res.ok) throw new Error(`${url} returned ${res.status}`)
      return (await res.json()) as T
    } catch (error) {
      if (attempt === 2) throw Object.assign(error as Error, { url })
    }
  }
}

/** Vulnerability ids for each query, in the same order. */
export async function vulnIds(queries: Query[]): Promise<string[][]> {
  type Batch = { results: { vulns?: { id: string }[]; next_page_token?: string }[] }
  const found: string[][] = queries.map(() => [])
  let pending: { index: number; token?: string }[] = queries.map((_, index) => ({ index }))
  while (pending.length > 0) {
    const batch = pending.splice(0, 1000) // OSV's limit per request
    const { results } = await getJson<Batch>('https://api.osv.dev/v1/querybatch', {
      queries: batch.map(({ index, token }) => {
        const { ecosystem, name, version } = queries[index]
        return { package: { ecosystem, name }, version, ...(token && { page_token: token }) }
      }),
    })
    results.forEach((result, i) => {
      const { index } = batch[i]
      found[index].push(...(result.vulns ?? []).map((v) => v.id))
      if (result.next_page_token) pending.push({ index, token: result.next_page_token })
    })
  }
  return found
}

export async function osvRecords(ids: string[]): Promise<Map<string, OsvRecord>> {
  const records = new Map<string, OsvRecord>()
  const queue = [...ids]
  const worker = async () => {
    for (let id = queue.pop(); id; id = queue.pop()) {
      const record = await getJson<OsvRecord>(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`).catch(() => null)
      if (record) records.set(id, record)
    }
  }
  await Promise.all(Array.from({ length: 20 }, worker))
  return records
}
