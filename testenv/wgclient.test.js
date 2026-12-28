// WireGuard clients survive the inbound form beside the peers, and a peer can become one
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob, btoa, crypto, location: { protocol: 'https:' } }, crypto, TextDecoder, btoa, atob, location: { hostname: 'vpn.example' } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.I = Inbound', context);
const { I } = context;
const plain = v => JSON.parse(JSON.stringify(v));

const peer = { privateKey: 'cHJpdmF0ZQ==', publicKey: 'cHVibGlj', preSharedKey: 'cHNr', allowedIPs: ['10.0.0.2/32'], comment: 'phone' };
const settings = I.WireguardSettings.fromJson({ secretKey: '', peers: [peer] });
assert.ok(!('clients' in plain(settings.toJson())), 'no empty client list is added');

settings.peerToClient(0);
const [client] = plain(settings.toJson().clients);
assert.strictEqual(settings.peers.length, 0);
assert.deepStrictEqual([client.publicKey, client.preSharedKey, client.allowedIPs, client.comment],
    ['cHVibGlj', 'cHNr', ['10.0.0.2/32'], 'phone']);
assert.ok(client.id && client.email);

const again = I.WireguardSettings.fromJson(plain(settings.toJson()));
assert.deepStrictEqual(plain(again.toJson().clients), [client]);
again.addPeer();
assert.deepStrictEqual(plain(again.peers[0].allowedIPs), ['10.0.0.3/32']);
// a stored client without a private key must not be given a new one
assert.strictEqual(I.WireguardSettings.Client.fromJson({ id: '1', publicKey: 'cHVibGlj' }).privateKey, '');

const inbound = I.fromJson({ protocol: 'wireguard', port: 51820, settings: plain(settings.toJson()) });
const text = inbound.genWireguardClientConfig(inbound.clients[0], 'wg');
for (const line of ['PrivateKey = cHJpdmF0ZQ==', 'Address = 10.0.0.2/32', 'PresharedKey = cHNr', 'Endpoint = vpn.example:51820']) {
    assert.ok(text.includes(line), line + '\n' + text);
}

const awg = I.Settings.getSettings('amneziawg');
assert.ok(awg.clients[0].publicKey);
awg.server.h1 = '123-234';
const awgSaved = plain(awg.toJson());
const awgRestored = I.Settings.fromJson('amneziawg', awgSaved);
assert.deepStrictEqual(plain(awgRestored.toJson()), awgSaved);
console.log('OK');
