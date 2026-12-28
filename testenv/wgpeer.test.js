// a peer's comment and client routes survive the form and reach the client file
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob }, TextDecoder });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.P = Inbound.WireguardSettings.Peer', context);
const peer = context.P.fromJson({ privateKey: 'k', publicKey: 'p', allowedIPs: ['10.0.0.2'], comment: 'phone', clientAllowedIPs: '10.0.0.0/8' });
assert.strictEqual(peer.toJson().comment, 'phone');
assert.strictEqual(peer.toJson().clientAllowedIPs, '10.0.0.0/8');
assert.ok(!context.P.fromJson({ publicKey: 'p', allowedIPs: [] }).toJson().comment);
console.log('OK');
