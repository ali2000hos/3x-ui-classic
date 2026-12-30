// new XHTTP configs leave the core's tuning defaults out; the WARP sockopt survives saving
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const load = (model, name) => {
    const context = vm.createContext({ window: { atob, crypto: require('crypto').webcrypto }, TextDecoder, TextEncoder, URL, URLSearchParams, atob });
    vm.runInContext(read('util/index.js') + read(`model/${model}.js`) + `;globalThis.M = ${name}`, context);
    return context.M;
};
const plain = v => JSON.parse(JSON.stringify(v));

const XHTTP = load('inbound', 'xHTTPStreamSettings');
assert.strictEqual(plain(new XHTTP().toJson()).scMaxEachPostBytes, undefined);
assert.strictEqual(plain(XHTTP.fromJson({ scMaxEachPostBytes: '5000' }).toJson()).scMaxEachPostBytes, '5000');

const Outbound = load('outbound', 'Outbound');
const xhttp = Outbound.fromJson({ protocol: 'vless', settings: { address: 'a', port: 1, id: 'i' }, streamSettings: { network: 'xhttp' } });
assert.strictEqual(plain(xhttp.toJson()).streamSettings.xhttpSettings.scMinPostsIntervalMs, undefined);
const warp = Outbound.fromJson({
    protocol: 'wireguard', settings: { secretKey: '', peers: [] },
    streamSettings: { sockopt: { domainStrategy: 'ForceIPv4v6' } },
});
assert.strictEqual(plain(warp.toJson()).streamSettings.sockopt.domainStrategy, 'ForceIPv4v6');
const split = Outbound.fromJson({protocol:'vless', settings:{address:'a',port:1,id:'i'},streamSettings:{network:'splithttp',splithttpSettings:{path:'/test',extra:{downloadSettings:{address:'download.test',port:443}}}}});
const stream=plain(split.toJson()).streamSettings;
assert.strictEqual(stream.network,'xhttp');
assert.strictEqual(stream.xhttpSettings.downloadSettings.address,'download.test');
assert.strictEqual(stream.xhttpSettings.downloadSettings.security,'none');
console.log('OK');
