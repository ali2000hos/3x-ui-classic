// Destinations ("exits") of a client survive the form; without ticks the key is absent.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob, btoa, crypto, location: { protocol: 'https:' } }, crypto, TextDecoder, btoa, atob, location: { hostname: 'vpn.example' } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.I = Inbound; globalThis.rows = exitRows; globalThis.supported = EXIT_PROTOCOLS; globalThis.hasExits = hasExits', context);
const { I, rows, supported, hasExits } = context;
const json = o => JSON.parse(JSON.stringify(o));

for (const [protocol, secret] of [['vless', 'id'], ['vmess', 'id'], ['trojan', 'password'], ['hysteria', 'auth']]) {
    assert(supported.includes(protocol));
    const load = client => I.fromJson({ protocol, port: 1234, settings: { clients: [client] } });
    const save = inbound => json(JSON.parse(inbound.settings.toString()).clients[0]);
    const stored = { [secret]: 'x', email: 'a', exits: ['0a1b2c3d', 'ffffffff'] };

    const inbound = load(stored);
    assert.deepStrictEqual(json(inbound.clients[0].exits), stored.exits);
    // unknown ids stay, also after the form's own copy of the inbound
    assert.deepStrictEqual(save(I.fromJson(inbound.toJson())).exits, stored.exits);
    // unticking the last one removes the key
    inbound.clients[0].exits = [];
    assert(!('exits' in save(inbound)));

    const plain = load({ [secret]: 'x', email: 'a' });
    assert.strictEqual(plain.clients[0].exits.length, 0);
    assert(!('exits' in save(plain)));
    plain.clients[0].exits.push('0a1b2c3d');
    assert.deepStrictEqual(save(plain).exits, ['0a1b2c3d']);
}

for (const [method, can] of [['2022-blake3-aes-256-gcm', true], ['2022-blake3-chacha20-poly1305', false], ['aes-256-gcm', false]]) {
    const inbound = I.fromJson({ protocol: 'shadowsocks', port: 1, settings: { method, clients: [{ password: 'x', email: 'a', exits: ['0a1b2c3d'] }] } });
    assert.strictEqual(hasExits(inbound), can, method);
}

const list = [{ id: '11111111', tag: 'de', name: 'Germany' }, { id: '22222222', tag: 'warp', name: 'warp' }];
assert.deepStrictEqual(json(rows(list, ['dead0000', '11111111'], ' DE ')), [
    { id: '11111111', name: 'Germany', tag: 'de', shown: true },
    { id: '22222222', name: 'warp', tag: '', shown: false },
    { id: 'dead0000', name: 'dead0000', tag: '', shown: true, removed: true },
]);
console.log('OK');
