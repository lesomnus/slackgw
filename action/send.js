'use strict'
const fs = require('node:fs')

async function send(env, request = fetch) {
  const { INPUT_URL, INPUT_GRANT, INPUT_TEXT, ACTIONS_ID_TOKEN_REQUEST_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN } = env
  const gateway = new URL(INPUT_URL)
  if (gateway.protocol !== 'https:' || gateway.href !== gateway.origin + '/') {
    throw Error('url must be an HTTPS origin without credentials, path or query')
  }
  if (!INPUT_GRANT || !INPUT_TEXT?.trim()) throw Error('grant and text are required')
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
  const response = await request(gateway.origin + '/v1/messages', {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30000),
    headers: { Authorization: 'Bearer ' + value, 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant: INPUT_GRANT, text: INPUT_TEXT })
  })
  if (!response.ok) throw Error('Gateway rejected message (HTTP ' + response.status + ')')
  const { ok, ts } = await response.json()
  if (!ok || typeof ts !== 'string' || !/^\d+\.\d+$/.test(ts)) throw Error('Invalid gateway response')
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
