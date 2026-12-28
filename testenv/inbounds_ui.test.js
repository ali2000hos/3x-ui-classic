// helpers of the inbounds page: live speed from traffic deltas
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/util/inbounds_ui.js`, 'utf8') +
  ';globalThis.liveSpeeds = liveSpeeds', context);

const s = context.liveSpeeds({
  traffics: [{ IsInbound: true, Tag: 'in', Up: 100, Down: 200 }, { IsOutbound: true, Tag: 'out', Up: 5, Down: 5 },
    { IsInbound: true, Tag: 'idle', Up: 0, Down: 0 }],
  clientTraffics: [{ email: 'a', up: 10, down: 0 }, { email: 'idle', up: 0, down: 0 }],
}, 10);
assert.deepStrictEqual(Object.keys(s.inbounds), ['in']);
assert.strictEqual(s.inbounds.in.down, 20);
assert.deepStrictEqual(Object.keys(s.clients), ['a']);
assert.strictEqual(s.clients.a.up, 1);
assert.strictEqual(Object.keys(context.liveSpeeds(null, 10).clients).length, 0);
console.log('OK');
