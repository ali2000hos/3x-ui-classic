// editing the direct list of the JSON subscription must not touch the block rules
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/model/setting.js`, 'utf8') +
  ';globalThis.R = SubJsonRules', context);
const R = context.R;
const defaults = [{ type: 'field', outboundTag: 'direct', ip: ['geoip:ir'] }];
let text = R.set('', 'block', 'domain', ['geosite:category-ads-all']);
text = R.toggleDirect(text, true, defaults);
text = R.set(text, 'block', 'ip', ['geoip:cn']);
assert.deepStrictEqual([...R.get(text, 'direct', 'ip')], ['geoip:ir']);
assert.strictEqual(JSON.parse(text)[0].outboundTag, 'block');
assert.ok(!R.hasTag(R.toggleDirect(text, false, defaults), 'direct'));
assert.strictEqual(R.set(R.set('', 'block', 'ip', ['a']), 'block', 'ip', []), '');
console.log('OK');
vm.runInContext(';globalThis.B = SubJsonBalancer', context);
let b = context.B.set('', 'strategy', 'leastLoad');
b = context.B.setWeights(b, ['de=2', 'junk', 'x=0']);
assert.deepStrictEqual([...context.B.weights(b)], ['de=2']);
assert.strictEqual(context.B.set(b, 'strategy', ''), '');
console.log('OK balancer');
const shared = vm.runInContext('shareProfileDefaults', context);
const template = shared(JSON.stringify([{name:'secret',source:'secret',inbounds:['secret'],filters:['ads','secret'],warp:'secret',strategy:'leastPing',dns:{token:'secret'},fakeDNS:true}]));
assert(!JSON.stringify(template).includes('secret'));
assert.equal(template[0].strategy,'leastPing');
assert.deepEqual([...template[0].filters],['ads']);
assert.throws(()=>shared('{}'));
