// speeds can be shown in bit/s (decimal units, 8 bits a byte)
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({ console });
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/util/index.js`, 'utf8') +
  ';globalThis.F = SizeFormatter', context);
assert.strictEqual(context.F.bitFormat(0), '0 bit');
assert.strictEqual(context.F.bitFormat(100), '800 bit');
assert.strictEqual(context.F.bitFormat(125000), '1.00 Mbit');
assert.strictEqual(context.F.bitFormat(312500000), '2.50 Gbit');
console.log('OK');
