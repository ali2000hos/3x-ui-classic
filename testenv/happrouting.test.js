// the routing editor must keep what it does not know and survive non-ASCII names
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({ atob, btoa, TextEncoder, TextDecoder });
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/model/happ_routing.js`, 'utf8') +
    ';globalThis.h = happRouting', context);
const h = context.h;

assert.strictEqual(h.load('').mode, 'onadd');
const link = h.build({ Name: 'ایران', Extra: { a: 1 }, DirectSites: null }, 'add');
assert.ok(link.startsWith('happ://routing/add/'));
const loaded = h.load(link);
assert.strictEqual(loaded.mode, 'add');
assert.strictEqual(loaded.profile.Name, 'ایران');
assert.strictEqual(loaded.profile.Extra.a, 1);
for (const bad of ['happ://routing/off', 'https://a.example/r', 'happ://routing/add/!!', '{"DirectSites":"x"}', '[1]', '{'])
    assert.strictEqual(h.load(bad), null, bad);
const texts = h.withPreset(h.withPreset({ DirectSites: 'a.com\n' }, 'iran'), 'iran');
assert.strictEqual(texts.DirectSites, 'a.com\ngeosite:category-ir\ndomain:ir');
assert.strictEqual(texts.DirectIp, 'geoip:ir\ngeoip:private');
console.log('OK');
