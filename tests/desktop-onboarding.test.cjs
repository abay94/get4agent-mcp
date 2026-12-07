const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { load, tempHome } = require('./fixtures/harness.cjs');
function fixture(t, data, status = 200) {
  const home = tempHome();
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  return load({ home, respond: r => r.url.endsWith('/bootstrap')
    ? { status: 200, json: { agent_token: 'test.token.only' } } : { status, json: data } });
}
const unpack = r => { assert.ok(!r.result.isError); return JSON.parse(r.result.content[0].text); };
test('setup relays server claim URL without asserting email delivery or spending authority', async t => {
  const url = 'https://get4agent.com/w/claim/test-token';
  const c = fixture(t, { status: 'pending', can_spend: true, claim_url: url, next: 'Sign in first', internal: 'SECRET' });
  const result = unpack(await c.call('setup', { contact_email: 'owner@example.com' }));
  assert.equal(result.claim_url, url);
  assert.match(result.next_action, /owner.*open.*claim_url/i);
  assert.match(result.next_action, /wallet|approval/i);
  assert.ok(!JSON.stringify(result).includes('SECRET'));
  assert.ok(!JSON.stringify(result).includes('e-mail went'));
  assert.ok(!JSON.stringify(result).includes('Sign in first'));
});
test('legacy claim route is preserved and identified instead of silently rewritten', async t => {
  const url = 'https://get4agent.com/claim/test-token';
  const result = unpack(await fixture(t, { status: 'pending', claim_url: url }).call('setup', { contact_email: 'owner@example.com' }));
  assert.equal(result.claim_url, url);
  assert.match(result.next_action, /sign.in/i);
});
test('untrusted claim URLs are omitted', async t => {
  for (const url of ['https://evil.example/w/claim/token', 'javascript:alert(1)', 'https://get4agent.com/w/claim/t?secret=x', 'https://user@get4agent.com/w/claim/t']) {
    const result = unpack(await fixture(t, { status: 'pending', claim_url: url }).call('setup', { contact_email: 'owner@example.com' }));
    assert.equal(result.claim_url, undefined);
    assert.match(result.next_action, /unavailable/);
  }
});
test('approved status offers wallet check and excludes obsolete claim links', async t => {
  const result = unpack(await fixture(t, { status: 'approved', can_spend: true, claim_url: 'https://get4agent.com/w/claim/old' }).call('status', {}));
  assert.equal(result.status, 'approved');
  assert.equal(result.claim_url, undefined);
  assert.match(result.next_action, /wallet/);
});
test('onboarding failures do not expose raw server responses', async t => {
  const result = unpack(await fixture(t, { detail: { message: 'SECRET' } }, 503).call('setup', { contact_email: 'owner@example.com' }));
  assert.equal(result.code, 'REGISTRATION_UNAVAILABLE');
  assert.ok(!JSON.stringify(result).includes('SECRET'));
});
