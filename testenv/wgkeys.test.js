// node testenv/wgkeys.test.js
// a WireGuard key in any spelling Xray accepts must show its public key, and a damaged one must not throw
const assert = require('node:assert/strict'), crypto = require('node:crypto'), fs = require('node:fs'), path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../web/assets/js/util/index.js'), 'utf8');
const start = source.indexOf('class Wireguard');
const Wireguard = eval('(' + source.slice(start, source.indexOf('\n}\n', start) + 2) + ')');
globalThis.window = { crypto: crypto.webcrypto };
const pkcs8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const secret = Buffer.alloc(32, 0xfb); // gives both + and / in base64
const jwk = crypto.createPublicKey(crypto.createPrivateKey({ key: Buffer.concat([pkcs8, secret]), format: 'der', type: 'pkcs8' })).export({ format: 'jwk' });
const want = Buffer.from(jwk.x, 'base64url').toString('base64');
for (const key of [secret.toString('base64'), secret.toString('base64url'), secret.toString('base64').replace('=', ''), secret.toString('hex')]) {
    const pair = Wireguard.generateKeypair(key);
    assert.equal(pair.publicKey, want, key);
    assert.equal(pair.privateKey, key);
}
for (const key of ['%%%', 'abc', 'half-typed_key']) assert.equal(Wireguard.generateKeypair(key).publicKey, '', key);
assert.equal(Wireguard.generateKeypair().publicKey.length, 44);
console.log('OK');
