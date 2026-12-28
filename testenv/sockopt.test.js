// mark and interface typed by hand must survive the outbound form
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') +
  ';globalThis.S = SockoptStreamSettings', context);
const out = context.S.fromJson({ mark: 255, interface: 'wg0' }).toJson();
assert.strictEqual(out.mark, 255);
assert.strictEqual(out.interface, 'wg0');
assert.ok(!('mark' in context.S.fromJson({ tcpMptcp: true }).toJson()));
console.log('OK');
