// a client's renewal and reset settings survive the form; unused ones are not written
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ console, window: { crypto: require('crypto').webcrypto, location: { protocol: 'https:' }, btoa }, btoa, Uint8Array, crypto: require('crypto').webcrypto });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.I = Inbound', context);
const kinds = [context.I.VmessSettings.VMESS, context.I.VLESSSettings.VLESS, context.I.TrojanSettings.Trojan,
  context.I.ShadowsocksSettings.Shadowsocks, context.I.HysteriaSettings.Hysteria];
const extra = { resetMax: 3, resetDay: 31, resetWeekday: 2, trafficReset: 'monthly', trafficResetDay: 5 };
for (const kind of kinds) {
  const json = kind.fromJson({ email: 'a', ...extra }).toJson();
  for (const [key, value] of Object.entries(extra)) assert.strictEqual(json[key], value, `${kind.name} ${key}`);
  const plain = kind.fromJson({ email: 'a' }).toJson();
  for (const key of Object.keys(extra)) assert.ok(!(key in plain), `${kind.name} writes ${key}`);
}
console.log('OK');
