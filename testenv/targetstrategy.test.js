// targetStrategy written by hand survives the outbound form
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') + ';globalThis.O = Outbound', context);
const base = { protocol: 'freedom', tag: 'direct', settings: {} };
assert.strictEqual(context.O.fromJson({ ...base, targetStrategy: 'UseIPv4' }).toJson().targetStrategy, 'UseIPv4');
assert.ok(!('targetStrategy' in context.O.fromJson(base).toJson()));
// the rules a freedom outbound dials by survive the form, under the key they were saved with
for (const key of ['firewall', 'finalRules']) {
    const settings = { [key]: [{ action: 'block', ip: ['geoip:private'], delay: '1-2', logLevel: 'info' }, { action: 'allow' }] };
    const saved = JSON.parse(JSON.stringify(context.O.fromJson({ ...base, settings }).toJson())).settings;
    assert.deepStrictEqual(saved[key], settings[key]);
    assert.ok(!((key === 'firewall' ? 'finalRules' : 'firewall') in saved));
}
console.log('OK');
