// a tunnel inbound written with the core's newer names keeps its target in the form
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ console, window: { crypto: require('crypto').webcrypto } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') +
  ';globalThis.S = Inbound.TunnelSettings', context);
const out = context.S.fromJson({ rewriteAddress: 'a.com', rewritePort: 53, allowedNetwork: 'udp' }).toJson();
assert.strictEqual(out.address, 'a.com');
assert.strictEqual(out.port, 53);
assert.strictEqual(out.network, 'udp');
console.log('OK');
