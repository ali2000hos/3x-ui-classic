// XDRIVE: only the chosen service's fields are saved, and a stored stream loads unchanged
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/util/index.js`, 'utf8'), context);
const run = (fn, arg) => JSON.parse(JSON.stringify(context[fn](arg)) ?? 'null');

const stored = { service: 's3', remoteFolder: 'f', secrets: ['a', 'b'], s3: { endpoint: 'https://s3.example', bucket: 'x', pathStyle: false }, xmux: { maxConnections: 2 } };
assert.deepStrictEqual(run('xdriveJson', context.xdriveForm(stored)), stored);
assert.deepStrictEqual(run('xdriveJson', context.xdriveForm({ service: 'Google Drive', secrets: ['1', '2', '3'] })),
    { service: 'google-drive', secrets: ['1', '2', '3'], remoteFolder: '' });
const error = (json, protocol = 'vless', auth = 'key') => context.xdriveError(context.xdriveForm(json), protocol, auth);
assert.strictEqual(error(stored), '');
assert.notStrictEqual(error(stored, 'trojan'), '');
assert.notStrictEqual(error(stored, 'vless', 'none'), '');
assert.notStrictEqual(error({}), '');
assert.notStrictEqual(error({ service: 'template', template: 'not json' }), '');
console.log('OK');
