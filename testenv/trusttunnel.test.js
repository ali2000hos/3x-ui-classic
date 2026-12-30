const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { location: {protocol:'https:'}, atob, crypto: require('crypto').webcrypto }, crypto: require('crypto').webcrypto, TextDecoder, TextEncoder });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.S = Inbound.TrustSettings', context);
const fresh = new context.S().toJson();
assert.ok(fresh.clients[0].id);
assert.ok(fresh.clients[0].password.length >= 12);
assert.ok(fresh.metricsPort > 1024 && fresh.metricsPort <= 65535);
Object.assign(fresh, {hostname:'example.org', address:'example.org:443', protocol:'both', certificate:'/cert.pem', privateKey:'/key.pem'});
fresh.clients[0].sessionLimit = 3;
assert.deepStrictEqual(JSON.parse(JSON.stringify(new context.S(fresh).toJson())), JSON.parse(JSON.stringify(fresh)));
console.log('OK');

const mieru = vm.runInContext('new Inbound.MieruSettings()', context);
assert.equal(mieru.version,'v3.41.0');
assert.equal(mieru.protocol,'TCP');
assert.ok(mieru.clients[0].password.length>=12);
Object.assign(mieru,{protocol:'UDP',previous:'v3.40.0',address:'example.org'});
assert.deepStrictEqual(new mieru.constructor(mieru.toJson()).toJson(),mieru.toJson());
