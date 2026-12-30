// socks and http proxies can be imported from a link
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob }, TextDecoder, TextEncoder, URL, URLSearchParams, atob });
vm.runInContext(read('util/index.js') + read('model/outbound.js') + ';globalThis.O = Outbound', context);
const parse = link => context.O.fromLink(link)?.toJson();
const socks = parse('socks5://u:p%40ss@1.2.3.4:1080#home');
assert.strictEqual(socks.protocol, 'socks');
assert.strictEqual(socks.tag, 'home');
assert.strictEqual(socks.settings.servers[0].users[0].pass, 'p@ss');
const b64 = parse(`socks://${Buffer.from('a:b').toString('base64')}@[2001:db8::1]:9`);
assert.strictEqual(b64.settings.servers[0].address, '2001:db8::1');
assert.strictEqual(b64.settings.servers[0].users[0].user, 'a');
const http = parse('http://proxy.example:8080');
assert.strictEqual(http.protocol, 'http');
assert.strictEqual(http.settings.servers[0].users.length, 0);
assert.strictEqual(parse('http://example.com/page?x=1'), undefined);
// "fm" masks and the TLS of a Hysteria2 link survive the import
const fm = encodeURIComponent(JSON.stringify({ tcp: [{ type: 'fragment', settings: { packets: 'tlshello', length: '10-20' } }] }));
const vless = parse(`vless://id@h.example:443?type=tcp&security=tls&sni=h.example&fm=${fm}#v`);
assert.strictEqual(vless.streamSettings.finalmask.tcp[0].type, 'fragment');
assert.strictEqual(parse('vless://id@h.example:443?type=tcp&fm=%7Bbroken').streamSettings.finalmask, undefined);
const vmess = parse(`vmess://${Buffer.from(JSON.stringify({ add: 'h.example', port: 443, id: 'id', net: 'tcp', fm: decodeURIComponent(fm) })).toString('base64')}`);
assert.strictEqual(vmess.streamSettings.finalmask.tcp.length, 1);
const hy = parse('hysteria2://pw@h.example:443?sni=h.example&pinSHA256=ab&obfs=salamander&obfs-password=x#h').streamSettings;
assert.strictEqual(hy.security, 'tls');
assert.strictEqual(hy.tlsSettings.serverName, 'h.example');
assert.deepStrictEqual([...hy.tlsSettings.alpn], ['h3']);
assert.strictEqual(hy.tlsSettings.pinnedPeerCertSha256, 'ab');
assert.strictEqual(hy.finalmask.udp[0].settings.password, 'x');
// the password arrives percent-encoded; a bare "%" is kept
for (const [sent, stored] of [['p%40s%3As%2F%25', 'p@s:s/%'], ['100%sure', '100%sure']]) {
    assert.strictEqual(parse(`hysteria2://${sent}@h.example:443?sni=h.example#h`).streamSettings.hysteriaSettings.auth, stored);
}
console.log('OK');

context.btoa=btoa;
vm.runInContext(read('util/config_tools.js'),context);
const convert=context.convertConfig;
for (const mode of ['Base64','URL']) {
    const input='آزمایش +/?'.repeat(5000);
    assert.equal(convert(mode+' −',convert(mode+' +',input)),input);
}
assert.equal(JSON.parse(convert('Link → Xray','socks5://u:p@localhost:1080')).outbounds[0].protocol,'socks');
assert.throws(()=>convert('Link → Xray','http://example.org:65536'));
assert.throws(()=>convert('Link → Xray','http://example.org:80\nunsupported://bad'));
assert.throws(()=>convert('JSON','null'));
assert.throws(()=>convert('Base64 −','/w=='));
