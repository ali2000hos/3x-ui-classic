// Both the single and bulk add dialogs use this factory after Delete all.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob, btoa, crypto, location: { protocol: 'https:' } }, crypto, TextDecoder, btoa, atob, location: { hostname: 'vpn.example' } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.I = Inbound', context);
const { I } = context;
for (const [method, clientMethod, bytes] of [
    ['aes-256-gcm','aes-256-gcm',32],
    ['2022-blake3-aes-128-gcm','',16],
    ['2022-blake3-aes-256-gcm','',32],
]) {
    const inbound = I.fromJson({ protocol:'shadowsocks', port:1234, settings:{method, clients:[]} });
    assert.strictEqual(inbound.clients.length, 0);
    const first = inbound.newShadowsocksClient();
    assert.strictEqual(first.method, clientMethod);
    assert.strictEqual(Buffer.from(first.password,'base64').length, bytes);
    inbound.clients.push(first);
    const second = inbound.newShadowsocksClient();
    assert.strictEqual(second.method, clientMethod);
    assert.notStrictEqual(second.password, first.password);
}
console.log('OK');
