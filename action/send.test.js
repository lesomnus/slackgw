const test = require('node:test')
const assert = require('node:assert/strict')
const send = require('./send')
const env = {
  INPUT_URL: 'https://notify.example.org/', INPUT_GRANT: 'release', INPUT_TEXT: 'Hello\n"world"',
  ACTIONS_ID_TOKEN_REQUEST_URL: 'https://issuer.example.org/id?job=1',
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'job'
}
test('requests a dedicated audience and sends the text to the grant', async () => {
  let calls = 0
  const ts = await send(env, async (url, options) => {
    assert.equal(options.redirect, 'error')
    if (++calls === 1) {
      assert.equal(url.searchParams.get('audience'), 'https://notify.example.org')
      assert.equal(url.searchParams.get('job'), '1')
      assert.equal(options.headers.Authorization, 'Bearer job')
      return Response.json({ value: 'oidc' })
    }
    assert.equal(url, 'https://notify.example.org/v1/release/chat.postMessage')
    assert.equal(options.headers.Authorization, 'Bearer oidc')
    assert.deepEqual(JSON.parse(options.body), {text: env.INPUT_TEXT})
    return Response.json({ok:true, ts:'123.456'})
  })
  assert.equal(ts,'123.456')
})
test('rejects invalid configuration before requesting a token', async () => {
  for (const INPUT_URL of ['http://example.org','https://u@example.org','https://example.org/path']) {
    await assert.rejects(send({...env, INPUT_URL}, assert.fail), /HTTPS origin/)
  }
  await assert.rejects(send({...env,ACTIONS_ID_TOKEN_REQUEST_TOKEN:''}, assert.fail), /id-token/)
})
test('sends a payload unchanged and escapes the grant', async () => {
  const payload = {text: 'hi', blocks: [{type: 'divider'}], thread_ts: '1.23'}
  const input = {...env, INPUT_GRANT: 'a/b', INPUT_TEXT: '', INPUT_PAYLOAD: JSON.stringify(payload)}
  await send(input, async (url, options) => {
    if (url instanceof URL) return Response.json({value:'oidc'})
    assert.equal(url, 'https://notify.example.org/v1/a%2Fb/chat.postMessage')
    assert.deepEqual(JSON.parse(options.body), payload)
    return Response.json({ok:true, ts:'123.456'})
  })
})
test('requires exactly one of text and a JSON object payload', async () => {
  for (const INPUT_PAYLOAD of ['[]', 'null', '"x"', '1', '{', '{} {}']) {
    await assert.rejects(send({...env, INPUT_TEXT: '', INPUT_PAYLOAD}, assert.fail), /payload must be a JSON object/)
  }
  await assert.rejects(send({...env, INPUT_PAYLOAD: '{}'}, assert.fail), /exactly one/)
  await assert.rejects(send({...env, INPUT_TEXT: ''}, assert.fail), /exactly one/)
})
test('reports a Slack rejection with only a well-formed error code', async () => {
  for (const [body, message] of [
    [{ok:false, error:'channel_not_found'}, 'Slack rejected message (channel_not_found)'],
    [{ok:false, error:'bad\n::error::x'}, 'Slack rejected message'],
    [{ok:false, error:['x']}, 'Slack rejected message'],
    [{ok:'true', ts:'1.2'}, 'Slack rejected message'],
    [{}, 'Slack rejected message']
  ]) {
    await assert.rejects(send(env, async url => Response.json(url instanceof URL ? {value:'oidc'} : body)), {message})
  }
})
test('does not echo an upstream error body or accept multiline outputs', async () => {
  for (const response of [new Response('sensitive',{status:403}), Response.json({ok:true,ts:'1.2\nkey=value'})]){
    await assert.rejects(send(env, async url => url instanceof URL ? Response.json({value:'oidc'}) : response), /HTTP 403|Invalid gateway response/)
  }
})
