// an MTProto inbound's settings survive the form, and a new secret carries the cover domain
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob, crypto: require('crypto').webcrypto }, crypto: require('crypto').webcrypto, TextDecoder, TextEncoder });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.S = Inbound.MtprotoSettings', context);
const secret = context.S.newSecret('example.com');
assert.match(secret, /^ee[0-9a-f]{32}6578616d706c652e636f6d$/);
const stored = {
    fakeTlsDomain: 'example.com',
    clients: [{ id: secret, email: 'a', enable: true, limitIp: 2 }],
    domainFronting: { ip: '127.0.0.1', port: 8443, proxyProtocol: true },
    routeThroughXray: true, routeXrayPort: 2000,
};
const saved = context.S.fromJson(stored).toJson();
assert.strictEqual(saved.clients[0].id, secret);
assert.strictEqual(saved.clients[0].limitIp, 2);
assert.strictEqual(saved.routeXrayPort, 2000);
assert.strictEqual(saved.domainFronting.port, 8443);
console.log('OK');
