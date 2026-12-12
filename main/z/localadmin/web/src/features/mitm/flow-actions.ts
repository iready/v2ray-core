import type { MitmFlowDetail, MitmMapRemoteRule } from '@/api/client'

export function parseFlowToMapSeed(url: string, fallbackHost = '', wholeHost = false): Partial<MitmMapRemoteRule> {
  try {
    const u = new URL(url)
    const proto = u.protocol.replace(/:$/, '').toLowerCase()
    const defaultPort = proto === 'https' ? '443' : proto === 'http' ? '80' : ''
    const port = u.port && u.port !== defaultPort ? u.port : ''
    return {
      from_proto: proto,
      from_host: u.hostname || fallbackHost,
      from_port: port,
      from_path: wholeHost ? '' : u.pathname || '',
      from_query: wholeHost ? '' : u.search ? u.search.slice(1) : '',
    }
  } catch {
    return {
      from_host: fallbackHost,
    }
  }
}

export function parentWildcardPath(path: string): string {
  const clean = path.trim().replace(/\*+$/, '')
  if (!clean || clean === '/') return '/*'
  const noTrail = clean.endsWith('/') ? clean.slice(0, -1) : clean
  const idx = noTrail.lastIndexOf('/')
  if (idx <= 0) return '/*'
  return `${noTrail.slice(0, idx)}/*`
}

export function pathnameOf(url: string): string {
  try {
    return new URL(url).pathname || '/'
  } catch {
    return url
  }
}

export function formatHeaders(h?: Record<string, string[]>): string {
  if (!h || Object.keys(h).length === 0) return '（无）'
  return Object.entries(h)
    .map(([k, v]) => `${k}: ${v.join(', ')}`)
    .join('\n')
}

export function prettyMaybe(text: string): string {
  const t = text.trim()
  if (!t || t.startsWith('[binary hex]')) return text
  try {
    return JSON.stringify(JSON.parse(t), null, 2)
  } catch {
    return text
  }
}

export function toCurl(d: MitmFlowDetail): string {
  const lines = [`curl -i -X ${d.method} '${d.url.replace(/'/g, `'\\''`)}'`]
  const hdrs = d.req_headers || {}
  for (const [k, vals] of Object.entries(hdrs)) {
    const lk = k.toLowerCase()
    if (lk === 'host' || lk === 'content-length' || lk === 'accept-encoding') continue
    for (const v of vals) {
      lines.push(`  -H '${k}: ${v.replace(/'/g, `'\\''`)}'`)
    }
  }
  if (d.req_body && d.req_body !== '（空）' && !d.req_body.startsWith('[binary hex]')) {
    lines.push(`  --data-raw '${d.req_body.replace(/'/g, `'\\''`)}'`)
  }
  return lines.join(' \\\n')
}

export function toFetch(d: MitmFlowDetail): string {
  const headers: Record<string, string> = {}
  for (const [k, vals] of Object.entries(d.req_headers || {})) {
    const lk = k.toLowerCase()
    if (lk === 'host' || lk === 'content-length' || lk === 'accept-encoding' || lk === 'connection') continue
    headers[k] = vals.join(', ')
  }
  const init: Record<string, unknown> = {
    method: d.method,
    headers,
  }
  if (d.req_body && d.req_body !== '（空）' && !d.req_body.startsWith('[binary hex]') && d.method !== 'GET' && d.method !== 'HEAD') {
    init.body = d.req_body
  }
  return `fetch(${JSON.stringify(d.url)}, ${JSON.stringify(init, null, 2)})`
}

export function formatFullFlow(d: MitmFlowDetail): string {
  const parts: string[] = [
    `${d.method} ${d.url}`,
    `Status: ${d.status_code || '—'} · Req: ${d.req_size}B · Resp: ${d.resp_size}B · ${d.duration_ms ?? 0}ms`,
    '',
    '=== Request Headers ===',
    formatHeaders(d.req_headers),
  ]
  if (d.req_body) {
    parts.push('', '=== Request Body ===', prettyMaybe(d.req_body))
  }
  parts.push('', '=== Response Headers ===', formatHeaders(d.resp_headers))
  if (d.resp_body) {
    parts.push('', '=== Response Body ===', prettyMaybe(d.resp_body))
  }
  return parts.join('\n')
}
