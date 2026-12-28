// targetStrategy written by hand survives the outbound form
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') + ';globalThis.O = Outbound', context);
const base = { protocol: 'freedom', tag: 'direct', settings: {} };
assert.strictEqual(context.O.fromJson({ ...base, targetStrategy: 'UseIPv4' }).toJson().targetStrategy, 'UseIPv4');
assert.ok(!('targetStrategy' in context.O.fromJson(base).toJson()));
console.log('OK');
