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
console.log('OK');
