// DNS outbound rules: old "reject"/"qtype" load, the core's current names are saved
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') + ';globalThis.R = Outbound.DNSRule', context);
const load = json => JSON.parse(JSON.stringify(context.R.fromJson(json).toJson()));
assert.deepStrictEqual(load({ action: 'reject', qtype: 28 }), { action: 'return', qType: 28 });
assert.deepStrictEqual(load({ action: 'return', qType: '1,3', rCode: 3 }), { action: 'return', qType: '1,3', rCode: 3 });
assert.deepStrictEqual(load({ action: 'drop', rCode: 3 }), { action: 'drop' });
console.log('OK');
