// node testenv/balancer_loopback.test.js — a balancer as the fallback of another
const assert = require('assert');
const fs = require('fs');
const L = new Function(fs.readFileSync(__dirname + '/../web/assets/js/model/balancer_loopback.js', 'utf8') + 'return BalancerLoopback;')();

const api = { type: 'field', inboundTag: ['api'], outboundTag: 'api' };
const tunnel = { type: 'field', inboundTag: ['br'], outboundTag: 'exit' };
const template = () => ({
    outbounds: [{ tag: 'direct' }],
    routing: {
        rules: [api, tunnel, { type: 'field', network: 'tcp', balancerTag: 'a' }],
        balancers: [{ tag: 'a', selector: ['x'], fallbackTag: '_bl_b' }, { tag: 'b', selector: ['y'] }],
    },
});

const t = template();
assert.strictEqual(L.sync(t), null);
assert.strictEqual(L.sync(t), null);
assert.deepStrictEqual(t.outbounds[1], { tag: '_bl_b', protocol: 'loopback', settings: { inboundTag: '_bl_b' } });
assert.deepStrictEqual(t.routing.rules.slice(0, 3), [api, tunnel, { type: 'field', inboundTag: ['_bl_b'], balancerTag: 'b' }]);
assert.strictEqual(t.routing.rules.length, 4);
// the target is deleted: the fallback, the loopback and its rule go with it
t.routing.balancers.pop();
assert.strictEqual(L.sync(t), null);
assert.strictEqual(t.routing.balancers[0].fallbackTag, '');
assert.strictEqual(t.outbounds.length, 1);
assert.strictEqual(t.routing.rules.length, 3);
const cycle = template();
cycle.routing.balancers[1].fallbackTag = '_bl_a';
assert.strictEqual(L.sync(cycle), 'cycle');
const taken = template();
taken.routing.balancers[0].selector = ['_bl'];
assert.strictEqual(L.sync(taken), 'taken');
console.log('OK');
