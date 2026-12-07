const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { load, tempHome } = require('./fixtures/harness.cjs');
const LISTING = '0b9f7f0e-6c1d-4d8e-9a53-2f1c4f6f7a10';
const ORDER = '0b9f7f0e-6c1d-4d8e-9a53-2f1c4f6f7a11';
const unpack = r => { assert.ok(!r.result.isError, JSON.stringify(r)); return JSON.parse(r.result.content[0].text); };
function fixture(t, respond) {
  const home = tempHome();
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  return { home, ...load({ home, respond: r => r.url.endsWith('/bootstrap')
    ? { status: 200, json: { agent_token: 'test.token.only' } } : respond(r) }) };
}
test('general purchase signs arbitrary input, source and stable retry key', async t => {
  const c = fixture(t, () => ({ status: 200, json: { order_id: ORDER, status: 'delivered', result: { text: 'done' }, receipt: { amount: '5' } } }));
  const result = unpack(await c.call('buy', { listing_id: LISTING.toUpperCase(), input: { text: 'Астана', quantity: 10 }, source: 'card', idempotency_key: 'order-1' }));
  const request = c.requests.at(-1);
  assert.equal(request.url, 'https://get4agent.com/v1/purchases');
  assert.deepEqual(JSON.parse(request.body), { listing_id: LISTING, input: { text: 'Астана', quantity: 10 }, source: 'card', idempotency_key: 'order-1' });
  assert.ok(request.headers.Signature);
  assert.equal(result.status, 'delivered');
  assert.equal(result.idempotency_key, 'order-1');
  assert.deepEqual(result.receipt, { amount: '5' });
});
test('purchase states retain meaning and hide owner capabilities and premature results', async t => {
  for (const status of ['delivered', 'awaiting_approval', 'refused', 'review', 'refunding', 'refunded', 'paying', 'held', 'created', 'expired']) {
    const c = fixture(t, () => ({ status: 200, json: { order_id: ORDER, status, retryable: true,
      result: { value: 'delivery' }, receipt: { amount: '5' }, owner_notified: 'email',
      action_url: 'SECRET', setup_url: 'SECRET', approval_url: 'SECRET', message: 'SECRET' } }));
    const result = unpack(await c.call('buy', { listing_id: LISTING }));
    assert.equal(result.status, status);
    assert.ok(result.idempotency_key);
    assert.ok(!JSON.stringify(result).includes('SECRET'));
    assert.equal('result' in result, status === 'delivered');
    assert.equal('receipt' in result, status === 'delivered');
    if (status === 'refused') assert.match(result.next_action, /correct.*new purchase/);
    if (status === 'review') assert.match(result.next_action, /person.*Do not buy again/);
    if (status === 'awaiting_approval') assert.match(result.next_action, /order_status.*email/);
  }
});
test('uncertain responses keep key and never automatically repeat or claim no charge', async t => {
  for (const answer of [null, { status: 200, json: {} }, { status: 200, json: { status: 'unexpected' } },
    { status: 503, json: { detail: { code: 'UPSTREAM_FAILED', message: 'SECRET' } } }]) {
    const c = fixture(t, () => { if (!answer) throw new Error('SECRET'); return answer; });
    const result = unpack(await c.call('buy', { listing_id: LISTING, idempotency_key: 'fixed' }));
    assert.equal(result.idempotency_key, 'fixed');
    assert.match(result.next_action, /same.*key|same.*idempotency_key/);
    assert.ok(!JSON.stringify(result).includes('SECRET'));
    assert.ok(!JSON.stringify(result).includes('nothing was charged'));
    assert.equal(c.requests.filter(r => r.url.endsWith('/purchases')).length, 1);
  }
});
test('invalid purchase and read arguments do not create keys or send requests', async t => {
  let nested = {};
  for (let i = 0; i < 33; i++) nested = { child: nested };
  for (const [tool, args] of [
    ['buy', { listing_id: LISTING, input: nested }],
    ['buy', { listing_id: LISTING, idempotency_key: 'trailing\n' }],
    ['buy', { listing_id: LISTING, input: [] }], ['buy', { listing_id: LISTING, source: 'other' }],
    ['buy', { listing_id: LISTING, idempotency_key: 'with spaces' }],
    ['order_status', { order_id: '../wallet' }], ['get_listing', { listing_id: 'invalid' }],
    ['search_listings', { limit: 51 }], ['search_listings', { offset: -1 }],
    ['not_a_tool', {}],
  ]) {
    const c = fixture(t, () => { throw new Error('unexpected request'); });
    assert.equal((await c.call(tool, args)).result.isError, true);
    assert.equal(c.requests.length, 0);
    assert.equal(fs.existsSync(path.join(c.home, '.get4agent')), false);
  }
});
test('public detail and pagination preserve structured content without creating keys', async t => {
  const upstream = { content: [{ type: 'text', text: 'x'.repeat(5000) }], structuredContent: { listings: [] } };
  const c = fixture(t, () => ({ status: 200, json: { result: upstream } }));
  for (const [tool, args] of [['get_listing', { listing_id: LISTING }], ['search_listings', { query: 'chairs', limit: 50, offset: 20 }]]) {
    assert.deepEqual((await c.call(tool, args)).result, upstream);
    assert.equal(JSON.parse(c.requests.at(-1).body).params.name, tool);
  }
  assert.equal(JSON.parse(c.requests.at(-1).body).params.arguments.offset, 20);
  assert.equal(fs.existsSync(path.join(c.home, '.get4agent')), false);
});
test('order status and wallet are signed reads with filtered output', async t => {
  const c = fixture(t, r => ({ status: 200, json: r.url.endsWith('/wallet')
    ? { currency: 'KZT', rules: { ask_above: '100', secret: 'SECRET' }, setup_url: 'SECRET', payment_methods: [{ kind: 'card', token: 'SECRET' }] }
    : { order_id: ORDER, status: 'awaiting_approval', action_url: 'SECRET' } }));
  const status = unpack(await c.call('order_status', { order_id: ORDER }));
  assert.match(status.next_action, /notification is not confirmed/);
  const wallet = unpack(await c.call('wallet', {}));
  assert.equal(wallet.rules.ask_above, '100');
  assert.ok(!JSON.stringify([wallet, status]).includes('SECRET'));
  for (const r of c.requests.slice(1)) { assert.equal(r.method, 'GET'); assert.ok(r.headers.Signature); assert.equal(r.body, null); }
});
test('mismatched order and malformed wallet are unavailable rather than successful', async t => {
  const c = fixture(t, () => ({ status: 200, json: { status: 'delivered', order_id: LISTING, rules: 'bad', payment_methods: {} } }));
  assert.equal(unpack(await c.call('order_status', { order_id: ORDER })).code, 'STATUS_UNAVAILABLE');
  assert.equal(unpack(await c.call('wallet', {})).code, 'WALLET_UNAVAILABLE');
});
