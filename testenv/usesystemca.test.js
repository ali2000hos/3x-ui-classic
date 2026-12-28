// useSystemCA survives the outbound form, and stays out of configs that do not use it
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + read('model/outbound.js') +
  ';globalThis.S = TlsStreamSettings', context);
assert.strictEqual(context.S.fromJson({ useSystemCA: true }).toJson().useSystemCA, true);
assert.strictEqual(JSON.parse(JSON.stringify(context.S.fromJson({}).toJson())).useSystemCA, undefined);
assert.strictEqual(context.S.fromJson({ echConfigList: ' AEX+DQ== \n' }).toJson().echConfigList, 'AEX+DQ==');
console.log('OK');
