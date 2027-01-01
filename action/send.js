'use strict'
const fs = require('node:fs')

function parse(text, payload) {
  if (!text?.trim() === !payload?.trim()) throw Error('Set exactly one of text and payload')
  if (!payload?.trim()) return { text }
  let message
  try { message = JSON.parse(payload) } catch {}
  if (!message || typeof message !== 'object' || Array.isArray(message)) throw Error('payload must be a JSON object')
  return message
}

async function send(env, request = fetch) {
  const { INPUT_URL, INPUT_GRANT, INPUT_TEXT, INPUT_PAYLOAD, ACTIONS_ID_TOKEN_REQUEST_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN } = env
  const gateway = new URL(INPUT_URL)
  if (gateway.protocol !== 'https:' || gateway.href !== gateway.origin + '/') {
    throw Error('url must be an HTTPS origin without credentials, path or query')
  }
  if (!INPUT_GRANT) throw Error('grant is required')
  const message = parse(INPUT_TEXT, INPUT_PAYLOAD)
  if (!ACTIONS_ID_TOKEN_REQUEST_URL || !ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    throw Error('Set id-token: write on the calling job')
  }
  const oidc = new URL(ACTIONS_ID_TOKEN_REQUEST_URL)
  oidc.searchParams.set('audience', gateway.origin)
  const result = await request(oidc, {
    redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { Authorization: 'Bearer ' + ACTIONS_ID_TOKEN_REQUEST_TOKEN }
  })
  if (!result.ok) throw Error('OIDC request failed (HTTP ' + result.status + ')')
  const { value } = await result.json()
  if (!value || typeof value !== 'string') throw Error('Missing OIDC token')
  const response = await request(gateway.origin + '/v1/' + encodeURIComponent(INPUT_GRANT) + '/chat.postMessage', {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30000),
    headers: { Authorization: 'Bearer ' + value, 'Content-Type': 'application/json' },
    body: JSON.stringify(message)
  })
  if (!response.ok) throw Error('Gateway rejected message (HTTP ' + response.status + ')')
  const { ok, ts, error } = await response.json()
  if (ok !== true) {
    const code = typeof error === 'string' && /^[a-z0-9_]+$/.test(error) ? ' (' + error + ')' : ''
    throw Error('Slack rejected message' + code)
  }
  if (typeof ts !== 'string' || !/^\d+\.\d+$/.test(ts)) throw Error('Invalid gateway response')
  return ts
}

module.exports = send
if (require.main === module) {
  send(process.env).then(ts => fs.appendFileSync(process.env.GITHUB_OUTPUT, 'ts=' + ts + '\n'))
    .catch(error => {
      console.error(error.constructor === Error ? error.message : 'Invalid input or request failed')
      process.exitCode = 1
    })
}
