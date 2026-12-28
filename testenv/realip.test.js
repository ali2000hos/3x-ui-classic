// the real visitor IP presets write the sockopt and transport fields
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ console, window: { crypto: require('crypto').webcrypto } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') +
  ';globalThis.S = StreamSettings', context);
const s = context.S.fromJson({ network: 'ws' });
s.sockoptSwitch = true;
assert.strictEqual(s.realIpPreset, 'off');
s.realIpPreset = 'cdn';
assert.deepStrictEqual([...s.toJson().sockopt.trustedXForwardedFor], ['CF-Connecting-IP']);
assert.strictEqual(s.realIpPreset, 'cdn');
s.realIpPreset = 'relay';
assert.strictEqual(s.ws.acceptProxyProtocol, true);
assert.strictEqual(s.sockopt.acceptProxyProtocol, true);
assert.strictEqual(s.sockopt.trustedXForwardedFor.length, 0);
s.realIpPreset = 'off';
s.sockoptSwitch = true;
assert.strictEqual(s.realIpPreset, 'off');
assert.strictEqual(s.ws.acceptProxyProtocol, false);
console.log('OK');
