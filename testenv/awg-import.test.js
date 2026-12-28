const fs = require('fs'), vm = require('vm'), assert = require('assert');
const {deflateSync} = require('zlib');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ Blob, TextDecoder, DecompressionStream, atob });
vm.runInContext(read('util/index.js') + read('model/outbound.js') + ';globalThis.O = Outbound', context);

const conf = `[Interface]
PrivateKey = private=
Address = 10.1.1.1/32, fd00::1/128
Jc = 4
H1 = 123-456
HeaderProtectionKey = hello=
RandomTrailers = On
DisableCookies = 0
DNS = 10.1.1.2, 10.1.1.3
PostUp = do-not-import
[Peer]
PublicKey = public=
PresharedKey = shared=
Endpoint = [2001:db8::1]:51820
PersistentKeepalive = 20-30`;
const plain = text => 'vpn://' + Buffer.from(text).toString('base64url');
function app(config) {
    const data = Buffer.from(JSON.stringify({description: 'آزمایش', containers: [
        {}, {awg: {last_config: JSON.stringify({config})}}
    ]}));
    const length = Buffer.alloc(4);
    length.writeUInt32BE(data.length);
    return 'vpn://' + Buffer.concat([length, deflateSync(data)]).toString('base64');
}

(async () => {
    const parse = link => context.O.fromAmneziaVPN(link);
    const profile = await parse(plain('# first\n' + conf));
    const json = JSON.parse(JSON.stringify(profile.toJson()));
    assert.strictEqual(json.protocol, 'amneziawg');
    assert.strictEqual(json.tag, 'first');
    assert.strictEqual(json.settings.secretKey, 'private=');
    assert.deepStrictEqual(json.settings.address, ['10.1.1.1/32', 'fd00::1/128']);
    assert.strictEqual(json.settings.dns, '10.1.1.2');
    assert.strictEqual(json.settings.jc, 4);
    assert.strictEqual(json.settings.s4, 0);
    assert.strictEqual(json.settings.h1, '123-456');
    assert.strictEqual(json.settings.headerProtectionKey, 'hello=');
    assert.strictEqual(json.settings.randomTrailers, true);
    assert.strictEqual(json.settings.disableCookies, false);
    assert.deepStrictEqual(json.settings.peers, [{publicKey:'public=', presharedKey:'shared=',
        endpoint:'[2001:db8::1]:51820', allowedIPs:['0.0.0.0/0', '::/0'], keepAlive:20}]);
    assert.ok(!JSON.stringify(json).includes('do-not-import'));
    assert.deepStrictEqual(JSON.parse(JSON.stringify(context.O.fromJson(json).toJson())), json);
    assert.deepStrictEqual(JSON.parse(JSON.stringify((await parse(app(conf))).toJson())), {...json, tag:'آزمایش'});
    assert.strictEqual(await parse(app(conf + '\n#' + 'x'.repeat(1 << 20))), null);
    assert.strictEqual(await parse(plain('[Interface]')), null);
    assert.strictEqual(await parse(plain(conf + '\n[Peer]')), null);
    assert.strictEqual(await parse('vpn://$'), null);
    console.log('OK');
})().catch(err => { console.error(err); process.exitCode = 1; });
