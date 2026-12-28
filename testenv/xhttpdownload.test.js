// the download endpoint is saved only when complete and carries the listener's own rules
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({});
vm.runInContext(read('util/index.js') + ';globalThis.F = xhttpDownloadForm; globalThis.J = xhttpDownloadJson', context);
const { F, J } = context;
const upload = { path: '/up', host: '', mode: 'auto', xPaddingBytes: '100-200', sessionPlacement: 'header', sessionKey: '' };
const ds = F({ xhttpSettings: { seqKey: 'stale' } });
assert.strictEqual(J(ds, upload, true), undefined); // no address yet
ds.address = 'd.example';
const out = JSON.parse(JSON.stringify(J(ds, upload, true)));
assert.deepStrictEqual(out.xhttpSettings, { path: '/up', xPaddingBytes: '100-200', sessionIDPlacement: 'header' });
assert.ok(!('realitySettings' in out) && out.tlsSettings);
assert.strictEqual(J(ds, upload, false).xhttpSettings.seqKey, 'stale'); // an outbound keeps what it imported
assert.strictEqual(J(ds, { ...upload, mode: 'stream-one' }, true), undefined);
console.log('OK');
