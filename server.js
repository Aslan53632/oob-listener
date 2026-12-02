// OOB listener for authorised security testing.
// Receives callbacks from SSRF, blind XSS, webhook and DNS-pivot probes,
// stores each hit in memory, and serves a live feed plus JSON export.
'use strict'

const http = require('node:http')
const crypto = require('node:crypto')

const PORT = Number(process.env.PORT || 8080)
const MAX_HITS = Number(process.env.MAX_HITS || 2000)
const TOKEN = process.env.LISTENER_TOKEN || ''

/** @type {Array<{id:string,at:string,method:string,path:string,ip:string,headers:Record<string,string>,body:string}>} */
const hits = []

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for']
  if (typeof fwd === 'string' && fwd.length > 0) return fwd.split(',')[0].trim()
  return req.socket.remoteAddress || 'unknown'
}

function record(req, body) {
  const hit = {
    id: crypto.randomUUID(),
    at: new Date().toISOString(),
    method: req.method || 'GET',
    path: req.url || '/',
    ip: clientIp(req),
    headers: { ...req.headers },
    body,
  }
  hits.push(hit)
  if (hits.length > MAX_HITS) hits.splice(0, hits.length - MAX_HITS)
  return hit
}

function esc(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function page() {
  const rows = hits
    .slice()
    .reverse()
    .map(
      (h) => `<article>
  <header><b>${esc(h.method)}</b> ${esc(h.path)} <span class="t">${esc(h.at)}</span>
  <span class="ip">${esc(h.ip)}</span></header>
  <pre>${esc(JSON.stringify(h.headers, null, 1))}</pre>
  ${h.body ? `<pre class="b">${esc(h.body)}</pre>` : ''}
</article>`,
    )
    .join('\n')

  return `<!doctype html><meta charset="utf-8"><title>OOB listener</title>
<style>
body{font:14px/1.45 ui-monospace,Menlo,Consolas,monospace;background:#0f1115;color:#d7dce5;margin:0;padding:20px}
h1{font-size:16px;color:#8fd6a0;margin:0 0 12px}
article{border:1px solid #263043;border-radius:6px;padding:10px;margin:0 0 10px;background:#151a23}
header{color:#8fb7ff;margin-bottom:6px}
.t,.ip{color:#6b7686;font-weight:400;margin-left:8px}
pre{margin:4px 0;white-space:pre-wrap;word-break:break-all;color:#a9b4c4}
pre.b{color:#e8c07d}
.empty{color:#6b7686}
</style>
<h1>OOB listener — ${hits.length} hit(s) recorded</h1>
${rows || '<p class="empty">No callbacks yet. Send a probe to any path on this host.</p>'}`
}

function authorised(req) {
  if (TOKEN === '') return true
  const header = req.headers['x-listener-token']
  const url = new URL(req.url || '/', 'http://localhost')
  return header === TOKEN || url.searchParams.get('token') === TOKEN
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://localhost')

  if (url.pathname === '/hits' || url.pathname === '/api/hits') {
    if (!authorised(req)) {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end('{"error":"unauthorised"}')
      return
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
    res.end(JSON.stringify({ count: hits.length, hits }, null, 2))
    return
  }

  if (url.pathname === '/clear' && req.method === 'POST') {
    if (!authorised(req)) {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end('{"error":"unauthorised"}')
      return
    }
    hits.length = 0
    res.writeHead(204)
    res.end()
    return
  }

  if (url.pathname === '/' || url.pathname === '/feed') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
    res.end(page())
    return
  }

  // Any other path is a probe. Buffer the body, record, answer with a tiny GIF so
  // image-context payloads still resolve cleanly.
  const chunks = []
  let size = 0
  req.on('data', (chunk) => {
    size += chunk.length
    if (size <= 65536) chunks.push(chunk)
  })
  req.on('end', () => {
    record(req, Buffer.concat(chunks).toString('utf8').slice(0, 8192))
    const gif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64')
    res.writeHead(200, { 'content-type': 'image/gif', 'content-length': gif.length, 'cache-control': 'no-store' })
    res.end(gif)
  })
})

server.listen(PORT, () => {
  console.log(`OOB listener on :${PORT}`)
  console.log(`  feed   http://localhost:${PORT}/`)
  console.log(`  json   http://localhost:${PORT}/hits`)
  console.log(TOKEN ? '  token  required' : '  token  none (set LISTENER_TOKEN to require one)')
})
