// a loopback outbound opened in the form keeps its inbound tag
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') +
  ';globalThis.O = Outbound', context);
const json = context.O.fromJson({ protocol: 'loopback', tag: 'again', settings: { inboundTag: 'second-pass' } }).toJson();
assert.strictEqual(json.protocol, 'loopback');
assert.strictEqual(json.settings.inboundTag, 'second-pass');
assert.ok(!json.streamSettings);
console.log('OK');
