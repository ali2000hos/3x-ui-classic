// the download endpoint is saved only when complete and carries the listener's own rules
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({URL});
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
const err = value => context.xhttpDownloadError({ ...upload, downloadSettings: value });
assert.strictEqual(err(ds), '');
assert.ok(context.xhttpDownloadError({mode:'stream-one',downloadSettings:ds}));
for (const address of ['https://d.example','host:443','x y','999.0.0.1','a\nb']) assert.ok(err({...ds,address}));
assert.strictEqual(err({...ds,address:'2001:db8::1'}),'');
for (const port of [0,65536,1.5]) assert.ok(err({...ds,port}));
const r = F({address:'d.example', security:'reality', realitySettings:{serverName:'d.example',password:'x'.repeat(43),shortId:'abcd'}});
assert.strictEqual(err(r),'');
r.realitySettings.publicKey='y'.repeat(43);
assert.strictEqual(J(r,upload,true).realitySettings.password,undefined);
r.realitySettings.shortId='123';
assert.ok(err(r));
console.log('OK');
