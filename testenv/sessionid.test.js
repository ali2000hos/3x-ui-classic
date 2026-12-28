// only a session id table the core accepts is written, and links carry the new names
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ console, window: { crypto: require('crypto').webcrypto } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') +
  ';globalThis.f = xhttpSessionId; globalThis.S = xHTTPStreamSettings; globalThis.I = Inbound', context);
const f = context.f;
assert.strictEqual(f('Base62', '16-32').sessionIDTable, 'Base62');
assert.strictEqual(f('number', 10).sessionIDLength, '10');
for (const [t, l] of [['number', '9'], ['a', '32'], ['hex', '0-32'], ['hex', ''], ['a b', '32'], ['', '32']])
  assert.strictEqual(Object.keys(f(t, l)).length, 0, `${t} ${l}`);
const s = context.S.fromJson({ sessionPlacement: 'header', sessionIDTable: 'hex', sessionIDLength: '8' });
assert.strictEqual(s.toJson().sessionIDLength, '8');
const extra = context.I.xhttpSessionExtra(s);
assert.strictEqual(extra.sessionIDPlacement, 'header');
assert.strictEqual(extra.sessionIDTable, 'hex');
console.log('OK');
