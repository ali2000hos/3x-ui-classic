// socks and http proxies can be imported from a link
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob }, TextDecoder });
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
console.log('OK');
