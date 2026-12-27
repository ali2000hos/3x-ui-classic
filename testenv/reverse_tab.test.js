// node testenv/reverse_tab.test.js — the five bugs of the 2.9.1 Reverse tab must stay fixed
const assert = require('assert');
const fs = require('fs');
const T = new Function(fs.readFileSync(__dirname + '/../web/assets/js/model/reverse.js', 'utf8') + 'return ReverseTunnel;')();

const hand = { type: 'field', inboundTag: ['in'], domain: ['full:x'], outboundTag: 'p' };
const template = () => ({
    outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'blocked', protocol: 'blackhole' },
        { tag: 't', protocol: 'vless', settings: { address: 'a', port: 1, reverse: { tag: 'p' } } }],
    routing: { rules: [{ type: 'field', inboundTag: ['api'], outboundTag: 'api' }, { type: 'field', ip: ['x'], outboundTag: 'blocked' }, hand] },
});
const inbounds = [{ id: 1, tag: 'in', protocol: 'vless', settings: JSON.stringify({ clients: [{ id: 'u', email: 'e', reverse: { tag: 'p' } }] }) }];

// 1: a bridge and a portal never share a row key
assert.strictEqual(new Set(T.rows(template(), inbounds).map(r => r.key)).size, 2);
// 3: a tag in use anywhere is refused
for (const tag of ['direct', 'in', 'p', 'api', 'reverse-exit']) assert(T.tagTaken(template(), inbounds, T.rows(template(), inbounds), tag), tag);
assert(!T.tagTaken(template(), inbounds, [], 'new'));
// 4: editing never duplicates the rule, and it goes after the api and blocking rules
const t = template();
const rule = { type: 'field', inboundTag: ['in'], outboundTag: 'p' };
T.setRule(t, 'portal', 'p', rule);
T.setRule(t, 'portal', 'p', rule);
assert.deepStrictEqual(t.routing.rules.indexOf(rule), 2);
assert.strictEqual(t.routing.rules.length, 4);
// 5: deleting removes only the tunnel's own rule
T.removeRule(t, 'portal', 'p');
assert.deepStrictEqual(t.routing.rules.filter(r => r === hand).length, 1);
assert.strictEqual(t.routing.rules.length, 3);
// a freedom exit needs an allow rule (2: the form refuses a tunnel with no inbound or exit)
assert(!T.exitPasses({ protocol: 'freedom', settings: {} }));
assert(T.exitPasses(T.newExit()));
assert(T.newExit(['1.2.3.4']).settings.finalRules[0].ip.includes('1.2.3.4'));
const balanced = template();
balanced.routing.balancers = [{ tag: 'b', selector: ['po'] }];
assert(T.tagTaken(balanced, [], [], 'portal-x'));
console.log('OK');
