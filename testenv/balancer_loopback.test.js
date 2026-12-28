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
const loopRule = { type: 'field', inboundTag: ['_bl_b'], balancerTag: 'b' };
assert.deepStrictEqual(t.routing.rules.slice(0, 3), [api, loopRule, tunnel]);
assert.strictEqual(t.routing.rules.length, 4);
// dragged down, or deleted, it comes back; a loopback never stays the default outbound
t.routing.rules.push(t.routing.rules.splice(1, 1)[0]);
t.outbounds.reverse();
assert.strictEqual(L.sync(t), null);
assert.deepStrictEqual(t.routing.rules[1], loopRule);
assert.strictEqual(t.outbounds[0].tag, 'direct');
t.routing.rules.splice(1, 1);
assert.strictEqual(L.sync(t), null);
assert.deepStrictEqual(t.routing.rules[1], loopRule);
// its balancer was stripped from the rule first, as when the target is deleted
delete t.routing.rules[1].balancerTag;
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
