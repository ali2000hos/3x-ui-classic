// a client's renewal and reset settings survive the form; unused ones are not written
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ console, window: { crypto: require('crypto').webcrypto, location: { protocol: 'https:' }, btoa }, btoa, Uint8Array, TextEncoder, crypto: require('crypto').webcrypto });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + ';globalThis.I = Inbound', context);
const kinds = [context.I.VmessSettings.VMESS, context.I.VLESSSettings.VLESS, context.I.TrojanSettings.Trojan,
  context.I.ShadowsocksSettings.Shadowsocks, context.I.HysteriaSettings.Hysteria,
  context.I.TuicSettings.Client, context.I.SingSettings.Client, context.I.MtprotoSettings.Mtproto, context.I.WireguardSettings.Client];
const extra = { sessionLimit: 2, resetMax: 3, resetDay: 31, resetWeekday: 2, trafficReset: 'monthly', trafficResetDay: 5 };
for (const kind of kinds) {
  const form = kind.fromJson({ email: 'a', ...extra });
  const json = form.toJson();
  for (const [key, value] of Object.entries(extra)) assert.strictEqual(json[key], value, `${kind.name} ${key}`);
  for (const [key, value] of Object.entries(extra)) assert.strictEqual(form[key], value, `${kind.name} form shows ${key}`);
  // what the admin changes or clears is what is saved
  const changed = { sessionLimit: 5, resetMax: 4, resetDay: 30, resetWeekday: 3, trafficReset: 'weekly', trafficResetDay: 6 };
  for (const [key, value] of Object.entries(changed)) {
    form[key] = value;
    assert.strictEqual(form.toJson()[key], value, `${kind.name} saves a changed ${key}`);
    form[key] = typeof value === 'number' ? 0 : '';
    assert.ok(!form.toJson()[key], `${kind.name} clears ${key}`);
  }
  const plain = kind.fromJson({ email: 'a' }).toJson();
  for (const key of Object.keys(extra)) assert.ok(!(key in plain), `${kind.name} writes ${key}`);
}
console.log('OK');
