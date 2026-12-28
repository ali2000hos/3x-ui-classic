// node testenv/cleanup.test.js — deleting outbounds repairs references and spares the tunnel
const assert = require('assert');
const fs = require('fs');
const C = new Function(fs.readFileSync(__dirname + '/../web/assets/js/model/cleanup.js', 'utf8') + 'return OutboundCleanup;')();

const template = () => ({
    outbounds: [{ tag: 'direct' }, { tag: 'a' }, { tag: 'ab' }, { tag: 'b' }, { tag: 'exit' },
        { tag: 't', protocol: 'vless', settings: { reverse: { tag: 'br' } } }],
    routing: {
        rules: [{ inboundTag: ['br'], outboundTag: 'exit' }, { ruleTag: 'one', ip: ['x'], outboundTag: 'b' },
            { domain: ['y'], balancerTag: 'bb' }, { domain: ['z'], balancerTag: 'aa', outboundTag: 'b' },
            { inboundTag: ['in'], outboundTag: 'portal' }],
        balancers: [{ tag: 'bb', selector: ['b'] }, { tag: 'aa', selector: ['a'], fallbackTag: 'b' }],
    },
    observatory: { subjectSelector: ['b'] },
});

let p = C.plan(template(), ['b']);
assert.deepStrictEqual(p.balancers, ['bb']);
assert.deepStrictEqual(p.rules, [{ label: 'one', keeps: '' }, { label: '#3', keeps: '' }, { label: '#4', keeps: 'aa' }]);
assert.strictEqual(p.template.routing.rules.length, 3);
assert.strictEqual(p.template.routing.balancers[0].fallbackTag, '');
assert(!p.template.observatory);
assert.deepStrictEqual(p.template.routing.rules[2], { inboundTag: ['in'], outboundTag: 'portal' });
// "a" is still a prefix of "ab", so the selector stays
p = C.plan(template(), ['a']);
assert.deepStrictEqual(p.template.routing.balancers[1].selector, ['a']);
assert.strictEqual(C.plan(template(), ['direct']).newDefault, 'a');
// the tunnel's connection and exit cannot go
assert.strictEqual(C.plan(template(), ['t']).error, 'tunnel');
assert.strictEqual(C.plan(template(), ['exit']).error, 'tunnel');
assert.strictEqual(C.plan(template(), template().outbounds.map(o => o.tag).filter(t => t !== 't')).error, 'tunnel');
const chained = template();
chained.outbounds[1].streamSettings = { sockopt: { dialerProxy: 'b' } };
assert.strictEqual(C.plan(chained, ['b']).error, 'chain');
assert.strictEqual(C.plan({ outbounds: [{ tag: 'a' }] }, ['a']).error, 'all');
// a fallback to another balancer that goes away is reported, and kept for tunnel traffic
const viaLoopback = tunnelRule => ({
    outbounds: [{ tag: 'direct' }, { tag: 'x1' }, { tag: 'y1' },
        { tag: 'b1', protocol: 'vless', settings: { reverse: { tag: 'br' } } }],
    routing: {
        rules: tunnelRule ? [{ type: 'field', inboundTag: ['br'], balancerTag: 'a' }] : [],
        balancers: [{ tag: 'a', selector: ['x'], fallbackTag: '_bl_b' }, { tag: 'b', selector: ['y'] }],
    },
});
const deleteY = t => new Function(fs.readFileSync(__dirname + '/../web/assets/js/model/cleanup.js', 'utf8') + 'return OutboundCleanup;')().plan(t, ['y1']);
assert.strictEqual(deleteY(viaLoopback(true)).error, 'tunnel');
assert.deepStrictEqual(deleteY(viaLoopback(false)).fallbacks, ['a']);
// deleting a balancer takes the rules that would be left without a destination
const b = C.planBalancer(template(), 'bb');
assert.deepStrictEqual(b.rules, [{ label: '#3', keeps: '' }]);
assert.strictEqual(b.template.routing.rules.length, 4);
assert.deepStrictEqual(b.template.routing.balancers.map(x => x.tag), ['aa']);
assert.deepStrictEqual(C.planBalancer(template(), 'aa').rules, [{ label: '#4', keeps: 'b' }]);
assert.strictEqual(C.planBalancer(viaLoopback(true), 'a').error, 'tunnel');
assert.strictEqual(C.planBalancer(viaLoopback(true), 'b').error, 'tunnel');
assert.deepStrictEqual(C.planBalancer(viaLoopback(false), 'b').fallbacks, ['a']);
// a hand-written rule may name its inbound as a plain string
const single = template();
single.routing.rules = [{ inboundTag: 'in', balancerTag: 'bb' }];
assert.deepStrictEqual(C.planBalancer(single, 'bb').rules, [{ label: '#1', keeps: '' }]);
console.log('OK');
