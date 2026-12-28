// helpers of the inbounds page: live speed from traffic deltas
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/util/inbounds_ui.js`, 'utf8') +
  ';globalThis.liveSpeeds = liveSpeeds; globalThis.sortableColumns = sortableColumns; globalThis.expiryRank = expiryRank', context);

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

const [plain, sorted] = context.sortableColumns([{ key: 'x' }, { key: 'port' }],
  { port: r => r.port }, { key: 'port', order: 'ascend' });
assert.strictEqual(plain.sorter, undefined);
assert.strictEqual(sorted.sortOrder, 'ascend');
assert.ok(sorted.sorter({ port: 80 }, { port: 443 }) < 0);
assert.ok(context.expiryRank(5, 100) < context.expiryRank(-1, 100));
assert.ok(context.expiryRank(-1, 100) < context.expiryRank(0, 100));
console.log('OK');
const entries = [1,2].map(id => ({
  id, enable: true, remark: 'Office' + id, protocol: 'vless',
  toInbound: () => ({ clients: [{email:'test',enable:true,comment:'Device',password:'secret'}] }),
  clientStats:[{ email:'test', enable:true, up:1, down:2, total:id===1?10:3, expiryTime:0 }],
}));
const find = filters => context.clientDirectory(entries,{text:'',...filters},['test'],1000);
assert.strictEqual(find({text:'deV',online:true}).length,1);
assert.strictEqual(find({state:'depleted',id:2})[0].used,3);
assert.strictEqual(find({state:'active',id:2}).length,0);
assert.strictEqual(find({text:'secret'}).length,0);
assert.notStrictEqual(find({})[0].key,find({})[1].key);
const col = {key:'client',width:120};
assert.strictEqual(context.sizedColumns([col],{client:200})[0].width,200);
assert.strictEqual(context.sizedColumns([col],{client:2})[0].width,120);
assert.strictEqual(col.width,120);
