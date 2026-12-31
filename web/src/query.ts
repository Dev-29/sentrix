// How a search is written in the address of the page, so that it can be linked to.
import type { Filter } from './api'

export const ops: Record<string, string> = {
  is: 'is',
  contains: 'contains',
  starts: 'starts with',
  ends: 'ends with',
  net: 'in network',
}

export const ranges: Record<string, { label: string; hours: number }> = {
  '15m': { label: 'Last 15 minutes', hours: 0.25 },
  '1h': { label: 'Last hour', hours: 1 },
  '24h': { label: 'Last 24 hours', hours: 24 },
  '7d': { label: 'Last 7 days', hours: 7 * 24 },
  '30d': { label: 'Last 30 days', hours: 30 * 24 },
}

export const defaultRange = '24h'

const hour = 3_600_000

export function timeRange(params: URLSearchParams, now: number): { from: string; to: string } {
  const from = params.get('from')
  const to = params.get('to')
  if (from && to) return { from, to }
  const range = ranges[params.get('range') ?? defaultRange] ?? { hours: 24 }
  // A clock can be ahead by up to a day, and such events shouldn't stay unseen.
  return { from: new Date(now - range.hours * hour).toISOString(), to: new Date(now + 24 * hour).toISOString() }
}

function formatFilter(f: Filter): string {
  const op = Object.entries(ops).find(([, name]) => name === f.op)?.[0] ?? 'is'
  return `${f.not ? '!' : ''}${op}:${encodeURIComponent(f.field)}:${f.value}`
}

export function parseFilters(params: URLSearchParams): Filter[] {
  return params.getAll('f').flatMap((text) => {
    const match = /^(!?)(\w+):([^:]*):([^]*)$/.exec(text)
    const op = ops[match?.[2] ?? '']
    if (!match || !op) return []
    let field = match[3] ?? ''
    try {
      field = decodeURIComponent(field)
    } catch {
      return []
    }
    return [{ not: match[1] === '!', op, field, value: match[4] ?? '' }]
  })
}

// searchPath returns the address of a search. range is a key of ranges or two times.
export function searchPath(filters: Filter[], range: string | { from: string; to: string }): `/${string}` {
  const params = new URLSearchParams(typeof range === 'string' ? { range } : range)
  for (const f of filters) params.append('f', formatFilter(f))
  return `/search?${params.toString()}`
}

// everythingWith returns the address of all recent events with a value.
export function everythingWith(field: string, value: string): `/${string}` {
  return searchPath([{ field, op: 'is', value, not: false }], '30d')
}

// isField reports whether events have a field with this name.
export function isField(name: string, known: { name: string }[]): boolean {
  return known.some((f) => f.name === name) || /^attributes\.\S+$/.test(name)
}

const looksLikeAddress = /^(\d{1,3}(\.\d{1,3}){3}|[\da-f]{0,4}(:[\da-f]{0,4}){2,7})$/i
const looksLikeNetwork = /^(\d{1,3}(\.\d{1,3}){3}|[\da-f]{0,4}(:[\da-f]{0,4}){2,7})\/\d{1,3}$/i

// guesses returns what someone who types a few words can mean, the most likely first.
export function guesses(text: string, known: { name: string }[]): Filter[] {
  const typed = text.trim()
  if (!typed) return []
  const filter = (field: string, value: string, op = 'is', not = false): Filter => ({ field, op, value, not })
  // Such as user.name:root, or as a filter is written elsewhere: user.name is not root.
  const match = /^([\w@.-]+)(?::\s*| (is not|is|contains|starts with|ends with|in network) )([^]+)$/.exec(typed)
  if (match && isField(match[1] ?? '', known)) {
    const op = match[2] ?? 'is'
    return [filter(match[1] ?? '', match[3] ?? '', op === 'is not' ? 'is' : op, op === 'is not')]
  }
  if (looksLikeAddress.test(typed)) return [filter('source.ip', typed), filter('destination.ip', typed), filter('raw', typed, 'contains')]
  if (looksLikeNetwork.test(typed)) return [filter('source.ip', typed, 'in network'), filter('destination.ip', typed, 'in network')]
  const anywhere = filter('raw', typed, 'contains')
  return /\s/.test(typed) ? [anywhere] : [anywhere, filter('host.name', typed), filter('user.name', typed)]
}
