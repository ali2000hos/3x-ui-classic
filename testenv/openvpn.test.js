const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') +
  ';globalThis.O = Outbound', context);
const form = new context.O();
form.tag = 'office';
form.sendThrough = '192.0.2.1';
form.protocol = 'openvpn';
const settings = {profile: 'client\nremote vpn.example 1194\n', username: 'name', password: ' pass ', serverName: 'vpn.example', disabled: false};
Object.assign(form.settings, settings);
const json = JSON.parse(JSON.stringify(form.toJson()));
assert.deepStrictEqual(json, {tag:'office', protocol:'openvpn', settings});
assert.deepStrictEqual(JSON.parse(JSON.stringify(context.O.fromJson(json).toJson())), json);
console.log('OK');
